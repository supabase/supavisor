defmodule Supavisor.TCPInfoTest do
  use ExUnit.Case, async: true

  alias Supavisor.Support.SSLHelper
  alias Supavisor.TCPInfo

  @moduletag :linux

  # TCP_ESTABLISHED, from linux/tcp_states.h
  @established 1

  setup do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(listener)
    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
    {:ok, server} = :gen_tcp.accept(listener)
    %{client: client, server: server}
  end

  test "reads a TCP socket", %{server: server} do
    assert {:ok, info} = TCPInfo.get({:gen_tcp, server})
    assert %{state: @established, total_retrans: 0} = info
    assert info.rtt in 1..999_999
  end

  test "reads a TLS socket", %{client: client, server: server} do
    {:ok, cert, key} = SSLHelper.setup_test_ssl_certificates()

    server_task =
      Task.async(fn ->
        receive do: (:start -> :ok)
        {:ok, tls} = :ssl.handshake(server, [certfile: cert, keyfile: key], 5_000)
        TCPInfo.get({:ssl, tls})
      end)

    :ok = :gen_tcp.controlling_process(server, server_task.pid)
    send(server_task.pid, :start)
    {:ok, _tls} = :ssl.connect(client, [verify: :verify_none], 5_000)

    assert {:ok, info} = Task.await(server_task)
    assert %{state: @established, total_retrans: 0} = info
    assert info.rtt in 1..999_999
  end

  test "returns an error for a closed socket", %{server: server} do
    :ok = :gen_tcp.close(server)
    assert {:error, _reason} = TCPInfo.get({:gen_tcp, server})
  end
end
