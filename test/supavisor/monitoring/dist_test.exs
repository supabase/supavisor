defmodule Supavisor.PromEx.Plugins.DistTest do
  use Supavisor.E2ECase, async: false

  alias Supavisor.PromEx.Plugins.Dist
  alias Supavisor.Support.Cluster

  @moduletag telemetry: true

  describe "polling_metrics/1" do
    test "properly exports metrics" do
      for polling_metric <- Dist.polling_metrics([]) do
        assert %PromEx.MetricTypes.Polling{metrics: [_ | _]} = polling_metric
        {m, f, a} = polling_metric.measurements_mfa
        assert function_exported?(m, f, length(a))

        for telemetry_metric <- polling_metric.metrics do
          assert Enum.any?(
                   [
                     Telemetry.Metrics.Distribution,
                     Telemetry.Metrics.Counter,
                     Telemetry.Metrics.LastValue,
                     Telemetry.Metrics.Sum
                   ],
                   fn struct -> is_struct(telemetry_metric, struct) end
                 )

          assert telemetry_metric.description
        end
      end
    end

    test "uses poll rate option" do
      for polling_metric <- Dist.polling_metrics(poll_rate: 1000) do
        assert %{poll_rate: 1000} = polling_metric
      end
    end

    test "reports transfer as counters and queue size as a gauge, tagged by target node" do
      metrics = Dist.polling_metrics([]) |> Enum.flat_map(& &1.metrics)

      for suffix <- [:send_bytes, :recv_bytes, :send_packets, :recv_packets] do
        name = [:supavisor, :prom_ex, :dist, suffix]
        metric = Enum.find(metrics, &(&1.name == name))

        assert metric, "expected a dist metric named #{inspect(name)}"
        assert metric.reporter_options[:prometheus_type] == "counter"
        assert metric.tags == [:target_node]
      end

      queue = Enum.find(metrics, &(&1.name == [:supavisor, :prom_ex, :dist, :port_queue_bytes]))
      assert queue.tags == [:target_node]
      refute queue.reporter_options[:prometheus_type] == "counter"
    end
  end

  describe "event_metrics/1" do
    test "counts busy distribution port suspensions" do
      assert %PromEx.MetricTypes.Event{metrics: [metric]} = Dist.event_metrics([])

      assert is_struct(metric, Telemetry.Metrics.Counter)
      assert metric.name == [:supavisor, :prom_ex, :dist, :busy, :total]
      assert metric.event_name == [:supavisor, :prom_ex, :dist, :busy]
      assert metric.description
    end
  end

  describe "emit_busy/0" do
    test "emits a busy event with a count of one" do
      ref = attach_handler([:supavisor, :prom_ex, :dist, :busy])

      assert :ok = Dist.emit_busy()

      assert_receive {^ref, {[:supavisor, :prom_ex, :dist, :busy], %{count: 1}, _}}
    end
  end

  describe "execute_buf_metrics/0" do
    test "emits the distribution buffer busy limit" do
      ref = attach_handler([:supavisor, :prom_ex, :dist])

      assert :ok = Dist.execute_buf_metrics()

      assert_receive {^ref, {[:supavisor, :prom_ex, :dist], %{buf_busy_limit_bytes: limit}, _}}
      assert limit == :erlang.system_info(:dist_buf_busy_limit)
    end
  end

  describe "execute_node_metrics/0" do
    test "emits queue size and transfer stats for each connected node" do
      {:ok, _peer, node} = Cluster.start_node()
      true = Node.connect(node)
      ref = attach_handler([:supavisor, :prom_ex, :dist, :node])

      assert :ok = Dist.execute_node_metrics()

      assert_receive {^ref,
                      {[:supavisor, :prom_ex, :dist, :node], measurements, %{target_node: ^node}}}

      assert %{
               port_queue_bytes: queue,
               send_bytes: send_bytes,
               recv_bytes: recv_bytes,
               send_packets: send_packets,
               recv_packets: recv_packets
             } = measurements

      assert is_integer(queue) and queue >= 0
      assert send_bytes > 0
      assert recv_bytes > 0
      assert send_packets > 0
      assert recv_packets > 0
    end

    test "zeroes a node's series once after it disconnects" do
      {:ok, _peer, node} = Cluster.start_node()
      true = Node.connect(node)
      ref = attach_handler([:supavisor, :prom_ex, :dist, :node])

      assert :ok = Dist.execute_node_metrics()
      assert_receive {^ref, {_, %{send_bytes: sent}, %{target_node: ^node}}}
      assert sent > 0

      true = Node.disconnect(node)
      wait_until_disconnected(node)

      assert :ok = Dist.execute_node_metrics()

      assert_receive {^ref,
                      {_,
                       %{
                         port_queue_bytes: 0,
                         send_bytes: 0,
                         recv_bytes: 0,
                         send_packets: 0,
                         recv_packets: 0
                       }, %{target_node: ^node}}}

      assert :ok = Dist.execute_node_metrics()
      refute_receive {^ref, {_, _, %{target_node: ^node}}}
    end
  end

  # Handlers run in the emitting process; ignore the app's own Dist poller.
  def handle_event(event_name, measurement, meta, {pid, ref}) do
    if self() == pid, do: send(pid, {ref, {event_name, measurement, meta}})
  end

  defp attach_handler(event) do
    ref = make_ref()

    :telemetry.attach({ref, :test}, event, &__MODULE__.handle_event/4, {self(), ref})

    on_exit(fn -> :telemetry.detach({ref, :test}) end)

    ref
  end

  defp wait_until_disconnected(node, tries \\ 50) do
    cond do
      node not in Node.list() ->
        :ok

      tries == 0 ->
        flunk("#{node} is still connected")

      true ->
        Process.sleep(20)
        wait_until_disconnected(node, tries - 1)
    end
  end
end
