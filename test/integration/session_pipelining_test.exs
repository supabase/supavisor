defmodule Supavisor.Integration.SessionPipeliningTest do
  # Pipelines queries in session mode and checks that the client only counts as idle
  # once Postgres is done with everything it sent.
  use Supavisor.DataCase, async: false

  import Supavisor.Asserts

  require Supavisor

  alias Supavisor.Manager
  alias Supavisor.Support.ProtocolClient

  @moduletag :integration

  # A single backend, so a backend checked back in is the one the next client gets.
  setup do
    db_conf = Application.get_env(:supavisor, Supavisor.Repo)
    tenant = "session_pipelining_#{System.unique_integer([:positive])}"

    {:ok, _} =
      Supavisor.Tenants.create_tenant(%{
        db_host: db_conf[:hostname],
        db_port: db_conf[:port],
        db_database: db_conf[:database],
        default_parameter_status: %{},
        external_id: tenant,
        require_user: true,
        client_heartbeat_interval: 0,
        users: [
          %{
            "db_user" => db_conf[:username],
            "db_password" => db_conf[:password],
            "pool_size" => 1,
            "max_clients" => 10,
            "mode_type" => "session"
          }
        ]
      })

    on_exit(fn ->
      Supavisor.stop(
        Supavisor.id(type: :single, tenant: tenant, user: db_conf[:username], mode: :session)
      )
    end)

    {:ok, tenant: tenant}
  end

  # The disconnect cleanup sends the reset query and checks the backend in once it's done.
  # While a client is wrongly counted as idle, the reset query is written after the queries
  # still running, and the first of them to finish is taken as its reply.
  test "doesn't give the next client a disconnected client's results", %{tenant: tenant} do
    a = connect(tenant)

    :ok =
      :gen_tcp.send(a, [
        query("SELECT 1"),
        query("SELECT pg_sleep(1)"),
        query("SELECT 'from_a', pg_sleep(1)")
      ])

    assert rows(recv_rfqs(a, 1)) == [["1"]]
    :ok = :gen_tcp.close(a)

    # A client connecting while the backend is checked out would get an overflow backend.
    assert_released(tenant)

    b = connect(tenant)
    :ok = :gen_tcp.send(b, query("SELECT 'from_b'"))

    assert rows(recv_rfqs(b, 1)) == [["from_b"]]
  end

  test "a graceful shutdown waits for a pipelined query", %{tenant: tenant} do
    sock = connect(tenant)

    :ok = :gen_tcp.send(sock, [query("SELECT 1"), query("SELECT 'done', pg_sleep(1)")])
    assert rows(recv_rfqs(sock, 1)) == [["1"]]

    {id, _pool} = pool_entry(tenant)
    shutdown = Task.async(fn -> Manager.graceful_shutdown(id, 5000, 6000) end)

    assert rows(recv_rfqs(sock, 1)) == [["done", ""]]
    assert :ok = Task.await(shutdown, 6000)
  end

  defp connect(tenant) do
    db_conf = Application.get_env(:supavisor, Supavisor.Repo)
    port = Application.get_env(:supavisor, :proxy_port_session)

    {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])
    ProtocolClient.authenticate(sock, "#{db_conf[:username]}.#{tenant}", db_conf[:password])
    sock
  end

  defp query(sql), do: <<?Q, byte_size(sql) + 5::32, sql::binary, 0>>

  defp recv_rfqs(sock, n), do: recv_rfqs(sock, n, [], <<>>)

  defp recv_rfqs(sock, n, acc, rest) do
    pkts = Enum.reverse(acc)

    if length(for <<?Z, 5::32, _status>> <- pkts, do: :ok) >= n do
      pkts
    else
      case :gen_tcp.recv(sock, 0, 5000) do
        {:ok, more} ->
          {new, rest} = Supavisor.Protocol.split_pkts(rest <> more)
          recv_rfqs(sock, n, Enum.reverse(new, acc), rest)

        {:error, reason} ->
          flunk("stopped receiving (#{inspect(reason)}) with rows #{inspect(rows(pkts))}")
      end
    end
  end

  defp rows(pkts), do: for(<<?D, _::32, _::16, cols::binary>> <- pkts, do: decode_cols(cols))

  defp decode_cols(<<>>), do: []

  defp decode_cols(<<len::32, val::binary-size(len), rest::binary>>),
    do: [val | decode_cols(rest)]

  defp assert_released(tenant) do
    {_id, pool} = pool_entry(tenant)

    assert_eventually(30, 100, fn ->
      {_state, _available, _overflow, checked_out} = :poolboy.status(pool)
      checked_out == 0
    end)
  end

  defp pool_entry(tenant) do
    entries =
      Registry.select(Supavisor.Registry.Tenants, [{{:"$1", :"$2", :_}, [], [{{:"$1", :"$2"}}]}])

    [entry] =
      for {{:pool, _, _, id}, pid} <- entries,
          Supavisor.id(id, :tenant) == tenant,
          do: {id, pid}

    entry
  end
end
