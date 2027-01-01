defmodule Supavisor.Integration.ClientIdleInTransactionTimeoutTest do
  use Supavisor.DataCase, async: false

  alias Supavisor.Support.ProtocolClient

  @moduletag :integration

  @timeout_ms 1000

  setup do
    %{db_conf: Application.get_env(:supavisor, Supavisor.Repo)}
  end

  test "server disconnects a client left idle inside a transaction", %{db_conf: db_conf} do
    sock = db_conf |> idle_in_transaction_tenant() |> connect()
    query(sock, "BEGIN")

    assert {:ok, err} = :gen_tcp.recv(sock, 0, @timeout_ms * 5)
    assert err =~ "25P03"
    assert {:error, :closed} = :gen_tcp.recv(sock, 0, 1000)
  end

  test "session mode disconnects a client left idle inside a transaction", %{db_conf: db_conf} do
    sock = db_conf |> idle_in_transaction_tenant(:session) |> connect()
    query(sock, "BEGIN")

    assert {:ok, err} = :gen_tcp.recv(sock, 0, @timeout_ms * 5)
    assert err =~ "25P03"
    assert {:error, :closed} = :gen_tcp.recv(sock, 0, 1000)
  end

  test "keeps a client that stays busy inside a transaction", %{db_conf: db_conf} do
    sock = db_conf |> idle_in_transaction_tenant() |> connect()
    query(sock, "BEGIN")

    for _ <- 1..4 do
      Process.sleep(div(@timeout_ms, 2))
      query(sock, "SELECT 1")
    end

    query(sock, "COMMIT")
  end

  test "frees the connection without its transaction", %{db_conf: db_conf} do
    tenant = idle_in_transaction_tenant(db_conf, :transaction, 1)

    sock = connect(tenant)
    query(sock, "BEGIN")

    assert {:ok, err} = :gen_tcp.recv(sock, 0, @timeout_ms * 5)
    assert err =~ "25P03"

    # The pool has a single connection.
    sock = connect(tenant)
    assert Enum.any?(query(sock, "SELECT 1"), &match?(<<?Z, 5::32, ?I>>, &1))
  end

  # Creates a require_user tenant with client_idle_in_transaction_timeout set.
  defp idle_in_transaction_tenant(db_conf, mode \\ :transaction, pool_size \\ 2) do
    suffix = :crypto.strong_rand_bytes(6) |> Base.encode16(case: :lower)
    tenant_id = "idle_in_transaction_#{System.unique_integer([:positive])}_#{suffix}"

    {:ok, _} =
      Supavisor.Tenants.create_tenant(%{
        db_host: db_conf[:hostname],
        db_port: db_conf[:port],
        db_database: db_conf[:database],
        external_id: tenant_id,
        require_user: true,
        default_parameter_status: %{"server_version" => "15.0"},
        client_idle_in_transaction_timeout: @timeout_ms,
        client_heartbeat_interval: 0,
        users: [
          %{
            "db_user" => db_conf[:username],
            "db_password" => db_conf[:password],
            "pool_size" => pool_size,
            "max_clients" => 10,
            "mode_type" => Atom.to_string(mode),
            "is_manager" => true
          }
        ]
      })

    on_exit(fn -> Supavisor.Tenants.delete_tenant_by_external_id(tenant_id) end)

    %{
      tenant: tenant_id,
      port: Application.get_env(:supavisor, :"proxy_port_#{mode}"),
      user: db_conf[:username],
      password: db_conf[:password]
    }
  end

  defp connect(%{tenant: tenant, port: port, user: user, password: password}) do
    {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])
    ProtocolClient.authenticate(sock, "#{user}.#{tenant}", password)
    sock
  end

  defp query(sock, sql) do
    :ok = :gen_tcp.send(sock, :pgo_protocol.encode_query_message(sql))
    recv_until_ready_for_query(sock)
  end

  defp recv_until_ready_for_query(sock, buffered \\ <<>>, packets \\ []) do
    {received_packets, rest} = Supavisor.Protocol.split_pkts(buffered)
    packets = packets ++ received_packets

    if Enum.any?(received_packets, &match?(<<?Z, _::binary>>, &1)) do
      packets
    else
      {:ok, more} = :gen_tcp.recv(sock, 0, 5000)
      recv_until_ready_for_query(sock, rest <> more, packets)
    end
  end
end
