defmodule Supavisor.PromEx.Plugins.Dist do
  @moduledoc """
  Distribution metrics: per-node data transfer and port queue, and busy-port suspensions.
  """

  use PromEx.Plugin

  @event_node [:supavisor, :prom_ex, :dist, :node]
  @event_buf [:supavisor, :prom_ex, :dist]
  @event_busy [:supavisor, :prom_ex, :dist, :busy]
  @prefix [:supavisor, :prom_ex, :dist]

  @impl true
  def polling_metrics(opts) do
    poll_rate = Keyword.get(opts, :poll_rate)

    [
      Polling.build(
        :supavisor_dist_node_events,
        poll_rate,
        {__MODULE__, :execute_node_metrics, []},
        [
          last_value(
            @prefix ++ [:port_queue_bytes],
            event_name: @event_node,
            description:
              "Bytes in the controller port's driver queue towards a node. Plateaus at the port " <>
                "busy watermark, so it only flags a stalled peer; it does not track the busy limit.",
            measurement: :port_queue_bytes,
            tags: [:target_node]
          ),
          last_value(
            @prefix ++ [:send_bytes],
            event_name: @event_node,
            description: "Cumulative bytes sent over the distribution connection to a node.",
            measurement: :send_bytes,
            tags: [:target_node],
            reporter_options: [prometheus_type: "counter"]
          ),
          last_value(
            @prefix ++ [:recv_bytes],
            event_name: @event_node,
            description:
              "Cumulative bytes received over the distribution connection from a node.",
            measurement: :recv_bytes,
            tags: [:target_node],
            reporter_options: [prometheus_type: "counter"]
          ),
          last_value(
            @prefix ++ [:send_packets],
            event_name: @event_node,
            description: "Cumulative packets sent over the distribution connection to a node.",
            measurement: :send_packets,
            tags: [:target_node],
            reporter_options: [prometheus_type: "counter"]
          ),
          last_value(
            @prefix ++ [:recv_packets],
            event_name: @event_node,
            description:
              "Cumulative packets received over the distribution connection from a node.",
            measurement: :recv_packets,
            tags: [:target_node],
            reporter_options: [prometheus_type: "counter"]
          )
        ]
      ),
      Polling.build(
        :supavisor_dist_buf_events,
        poll_rate,
        {__MODULE__, :execute_buf_metrics, []},
        [
          last_value(
            @prefix ++ [:buf_busy_limit_bytes],
            event_name: @event_buf,
            description:
              "Distribution buffer busy limit (+zdbbl); senders are suspended above it.",
            measurement: :buf_busy_limit_bytes
          )
        ]
      )
    ]
  end

  @impl true
  def event_metrics(_opts) do
    Event.build(
      :supavisor_dist_busy_event_metrics,
      [
        counter(
          @prefix ++ [:busy, :total],
          event_name: @event_busy,
          description:
            "Number of times a process was suspended sending to a node over a busy distribution port."
        )
      ]
    )
  end

  @spec execute_node_metrics() :: :ok
  def execute_node_metrics do
    Enum.each(node_stats(), fn {node, stats} ->
      :telemetry.execute(@event_node, stats, %{target_node: node})
    end)
  end

  @doc "Records a process being suspended by a busy distribution port."
  @spec emit_busy() :: :ok
  def emit_busy, do: :telemetry.execute(@event_busy, %{count: 1}, %{})

  @spec execute_buf_metrics() :: :ok
  def execute_buf_metrics do
    :telemetry.execute(
      @event_buf,
      %{buf_busy_limit_bytes: :erlang.system_info(:dist_buf_busy_limit)},
      %{}
    )
  end

  @type node_stats :: %{
          port_queue_bytes: non_neg_integer(),
          send_bytes: non_neg_integer(),
          recv_bytes: non_neg_integer(),
          send_packets: non_neg_integer(),
          recv_packets: non_neg_integer()
        }

  @doc """
  Stats per connected node. Only connections whose controller is a port (inet_tcp dist)
  are reported; others (e.g. TLS dist) are skipped.
  """
  @spec node_stats() :: [{node(), node_stats()}]
  def node_stats do
    Enum.flat_map(Node.list(), fn node ->
      with {:ok, info} <- :net_kernel.node_info(node),
           {:ok, port} <- controller_port(info[:owner]),
           {:ok, stats} <- port_stats(port) do
        [{node, stats}]
      else
        _ -> []
      end
    end)
  end

  # The dist controller port is linked to the connection owner process.
  defp controller_port(owner) when is_pid(owner) do
    with {:links, links} <- Process.info(owner, :links),
         port when is_port(port) <- Enum.find(links, &is_port/1) do
      {:ok, port}
    else
      _ -> :error
    end
  end

  defp controller_port(_), do: :error

  defp port_stats(port) do
    with {:queue_size, queue_size} <- Port.info(port, :queue_size),
         {:ok, stat} <- :inet.getstat(port) do
      {:ok,
       %{
         port_queue_bytes: queue_size,
         send_bytes: Keyword.get(stat, :send_oct, 0),
         recv_bytes: Keyword.get(stat, :recv_oct, 0),
         send_packets: Keyword.get(stat, :send_cnt, 0),
         recv_packets: Keyword.get(stat, :recv_cnt, 0)
       }}
    else
      _ -> :error
    end
  end
end
