defmodule Supavisor.MetricsCleaner do
  @moduledoc false

  use GenServer
  require Logger
  require Supavisor

  @interval :timer.minutes(30)
  @name __MODULE__
  @tenant_registry_table :syn_registry_by_name_tenants

  def start_link(args),
    do: GenServer.start_link(__MODULE__, args, name: @name)

  def clean do
    GenServer.cast(@name, :clean)
  end

  @doc """
  Unmarks the metrics of a pool that started. If the pool is down again by the
  next cycle they are marked again instead of swept, so that what the pool wrote
  in between is exported before it is deleted.
  """
  @spec pool_started(Supavisor.id()) :: :ok
  def pool_started(id) do
    GenServer.cast(@name, {:pool_started, id})
  end

  def init(_args) do
    Logger.info("Starting MetricsCleaner")

    :telemetry.attach(
      {__MODULE__, :report},
      [:supavisor, :metrics_cleaner, :stop],
      &__MODULE__.__report_long_cleanups__/4,
      []
    )

    {:ok, %{check_ref: check(), pending: %{}}}
  end

  @doc false
  def __report_long_cleanups__(_event_name, %{duration: duration}, _metadata, _config) do
    exec_time = :erlang.convert_time_unit(duration, :native, :millisecond)

    if exec_time > :timer.seconds(5),
      do: Logger.warning("Metrics check took: #{exec_time} ms")
  end

  def handle_continue(:clean, state) do
    Process.cancel_timer(state.check_ref)

    new_pending =
      :telemetry.span([:supavisor, :metrics_cleaner], %{}, fn ->
        {sweep_count, new_pending} = mark_and_sweep(state.pending)

        if sweep_count > 0 do
          Logger.info("Cleaned #{sweep_count} orphaned metrics")
        end

        {new_pending, %{orphaned_metrics: sweep_count}, %{}}
      end)

    {:noreply, %{state | check_ref: check(), pending: new_pending}}
  end

  def handle_cast(:clean, state) do
    {:noreply, state, {:continue, :clean}}
  end

  def handle_cast({:pool_started, id}, state) do
    # pending keys are built from tags, which don't carry upstream_tls
    pool = Supavisor.id(id, upstream_tls: false)

    {:noreply, %{state | pending: Map.delete(state.pending, pool)}}
  end

  def handle_info(:check, state) do
    {:noreply, state, {:continue, :clean}}
  end

  def handle_info(msg, state) do
    Logger.error("Unexpected message: #{inspect(msg)}")
    {:noreply, state}
  end

  defp check, do: Process.send_after(self(), :check, @interval)

  defp mark_and_sweep(pending) do
    {_, {tags_tid, metric_tids, reverse_tags_tid, cache_tid}} =
      Peep.Persistent.storage(Supavisor.Monitoring.PromEx.Metrics)

    pending = pending |> Map.values() |> Enum.concat() |> MapSet.new()

    # Phase 1: Sweep — delete everything for tags_ids marked in the previous
    # cycle whose tenant is still down.
    sweep_count = sweep(pending, tags_tid, metric_tids, reverse_tags_tid, cache_tid)

    # Phase 2: Mark — find orphaned tags_ids. They'll be swept next cycle
    # unless their pool starts before then.
    new_pending =
      metric_tids
      |> mark(reverse_tags_tid)
      |> Enum.group_by(&pool(&1, reverse_tags_tid))

    {sweep_count, new_pending}
  end

  defp sweep(pending, tags_tid, metric_tids, reverse_tags_tid, cache_tid) do
    # A tenant that came back since it was marked keeps its ids. The check and
    # the removal are done one id at a time, so that a tenant coming back has
    # as little time as possible to write to an id that is about to be deleted.
    pending =
      pending
      |> Enum.reduce([], fn tags_id, acc ->
        if orphaned?(tags_id, reverse_tags_tid) do
          stop_writes_and_exports(tags_id, tags_tid, reverse_tags_tid, cache_tid)
          [tags_id | acc]
        else
          acc
        end
      end)
      |> MapSet.new()

    if MapSet.size(pending) == 0 do
      0
    else
      sweep_count =
        metric_tids
        |> Tuple.to_list()
        |> Enum.sum_by(&sweep_metric_table(&1, pending))

      Enum.each(pending, fn tags_id ->
        :ets.delete(reverse_tags_tid, tags_id)
        :ets.delete(cache_tid, tags_id)
      end)

      sweep_count
    end
  end

  # Deleting an id's rows takes a while. Once the id is out of tags_tid, a
  # write for the same tags gets a new id, and a scrape would show the old and
  # the new id as two series with the same labels. To prevent that, the old id
  # is flagged as :deleted in cache_tid first, which makes the exporter skip it.
  defp stop_writes_and_exports(tags_id, tags_tid, reverse_tags_tid, cache_tid) do
    with {:ok, tags} <- resolve_tags(reverse_tags_tid, tags_id) do
      :ets.insert(cache_tid, {tags_id, :deleted})
      :ets.delete_object(tags_tid, {tags, tags_id})
    end
  end

  defp sweep_metric_table(tid, pending) do
    :ets.foldl(
      fn {{_metric_id, tags_id} = key, _val}, acc ->
        if MapSet.member?(pending, tags_id) do
          :ets.delete(tid, key)
          acc + 1
        else
          acc
        end
      end,
      0,
      tid
    )
  end

  defp mark(metric_tids, reverse_tags_tid) do
    all_tags_ids =
      metric_tids
      |> Tuple.to_list()
      |> Enum.reduce(MapSet.new(), fn tid, acc ->
        :ets.foldl(
          fn {{_metric_id, tags_id}, _val}, inner_acc ->
            MapSet.put(inner_acc, tags_id)
          end,
          acc,
          tid
        )
      end)

    orphaned = MapSet.filter(all_tags_ids, &orphaned?(&1, reverse_tags_tid))

    # Marked ids stay in tags_tid: a tenant that comes back before the sweep
    # keeps writing to the same id.
    gauge_ids = gauge_metric_ids()
    Enum.each(orphaned, &delete_gauges(metric_tids, gauge_ids, &1))

    orphaned
  end

  # Ids with no reverse mapping are leftovers of a write that raced a sweep.
  defp orphaned?(tags_id, reverse_tags_tid) do
    case resolve_tags(reverse_tags_tid, tags_id) do
      {:ok, tags} -> tags[:tenant] != nil and tenant_down?(tags)
      {:error, :not_found} -> true
    end
  end

  # A marked id stays exported until the sweep so that the last counts of a pool
  # that stopped are not lost. Its gauges are dropped right away instead: nothing
  # sets them to zero when the pool stops, so they would stay at the last reading.
  defp delete_gauges(metric_tids, gauge_ids, tags_id) do
    for tid <- Tuple.to_list(metric_tids), gauge_id <- gauge_ids do
      :ets.delete(tid, {gauge_id, tags_id})
    end

    :ok
  end

  # Only tenant-tagged ids are marked, so only tenant-tagged gauges matter.
  defp gauge_metric_ids do
    persistent = Peep.Persistent.fetch(Supavisor.Monitoring.PromEx.Metrics)

    for {id, %Telemetry.Metrics.LastValue{tags: tags, reporter_options: opts}} <-
          Peep.Persistent.ids_to_metrics(persistent),
        :tenant in tags,
        to_string(opts[:prometheus_type] || "gauge") == "gauge",
        do: id
  end

  defp resolve_tags(reverse_tags_tid, tags_id) do
    case :ets.lookup(reverse_tags_tid, tags_id) do
      [{_, tags}] -> {:ok, tags}
      [] -> {:error, :not_found}
    end
  end

  # The pool that writes metrics with these tags, or nil if the tags do not
  # name one. Tags do not say whether the pool uses TLS upstream, so the id is
  # always built without it.
  defp pool(tags_id, reverse_tags_tid) do
    case resolve_tags(reverse_tags_tid, tags_id) do
      {:ok, tags} -> pool(tags)
      {:error, :not_found} -> nil
    end
  end

  defp pool(%{
         type: type,
         mode: mode,
         user: user,
         tenant: tenant,
         db_name: db,
         search_path: search_path
       }) do
    Supavisor.id(
      type: type,
      tenant: tenant,
      user: user,
      mode: mode,
      db: db,
      search_path: search_path,
      upstream_tls: false
    )
  end

  defp pool(_tags), do: nil

  defp tenant_down?(%{type: _, mode: _, user: _, tenant: _, db_name: _, search_path: _} = tags) do
    pool = pool(tags)
    tls_pool = Supavisor.id(pool, upstream_tls: true)

    not registered?(pool) and not registered?(tls_pool)
  end

  defp tenant_down?(%{tenant: tenant}) do
    Registry.lookup(Supavisor.Registry.TenantSups, tenant) == []
  end

  defp tenant_down?(_), do: false

  defp registered?(pool), do: :ets.member(@tenant_registry_table, pool)
end
