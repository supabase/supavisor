defmodule Supavisor.ErlSysMonTest do
  use ExUnit.Case, async: false
  import ExUnit.CaptureLog
  alias Supavisor.ErlSysMon

  # ErlSysMon takes over the global system monitor; put it back so the app's own keeps working.
  setup do
    previous = :erlang.system_monitor()

    on_exit(fn ->
      case previous do
        {pid, opts} -> if Process.alive?(pid), do: :erlang.system_monitor(pid, opts)
        :undefined -> :erlang.system_monitor(:undefined)
      end
    end)
  end

  test "starts and configures monitor with custom name" do
    assert {:ok, pid} = ErlSysMon.start_link(name: __MODULE__)
    assert Process.whereis(__MODULE__) == pid

    {monitor_pid, settings} = :erlang.system_monitor()
    assert monitor_pid == pid

    [
      :busy_dist_port,
      :busy_port,
      {:long_gc, 250},
      {:long_schedule, 100},
      {:long_message_queue, {0, 1_000}},
      {:large_heap, 3_276_800}
    ]
    |> Enum.each(&assert &1 in settings)

    test_msg = {:monitor, self(), :test_pid, :busy_port}

    log =
      capture_log(fn ->
        send(pid, test_msg)
        Process.sleep(100)
      end)

    assert log =~ "Supavisor.ErlSysMon message:"
    assert log =~ inspect(test_msg)

    Process.exit(pid, :normal)
  end

  test "emits a dist busy event on busy_dist_port" do
    {:ok, pid} = ErlSysMon.start_link(name: :busy_dist_sys_mon)
    ref = make_ref()
    test_pid = self()

    :telemetry.attach(
      {__MODULE__, ref},
      [:supavisor, :prom_ex, :dist, :busy],
      fn _, measurements, _, _ -> send(test_pid, {ref, measurements}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach({__MODULE__, ref}) end)

    capture_log(fn ->
      send(pid, {:monitor, self(), :busy_dist_port, :some_port})
      assert_receive {^ref, %{count: 1}}
    end)

    Process.exit(pid, :normal)
  end

  test "starts with default name when no args provided" do
    pid = Process.whereis(ErlSysMon)
    assert is_pid(pid)
    assert Process.alive?(pid)

    assert {:error, {:already_started, ^pid}} = ErlSysMon.start_link([])
  end

  test "enriches log with registered_name, label, message_queue_len and total_heap_size" do
    pid = Process.whereis(ErlSysMon)
    assert is_pid(pid)

    :proc_lib.set_label({:test_label, self()})
    test_msg = {:monitor, self(), :test_pid, :busy_port}

    log =
      capture_log(fn ->
        send(pid, test_msg)
        Process.sleep(100)
      end)

    assert log =~ "Supavisor.ErlSysMon message:"
    assert log =~ inspect(test_msg)
    assert log =~ "registered_name: []"
    assert log =~ "label: {:test_label, #{inspect(self())}}"
    assert log =~ "message_queue_len: "
    assert log =~ "total_heap_size: "
  end
end
