defmodule Supavisor.Integration.ConnectionRequestClusterTest do
  use Supavisor.DataCase, async: false

  require Supavisor

  import Supavisor.Asserts

  alias Postgrex, as: P
  alias Supavisor.Support.Cluster
  alias Supavisor.Support.Cluster.PortConfig

  @tenant_prefix "cluster_pool_tenant_"

  defp start_nodes do
    {:ok, peer1, node1} =
      Cluster.start_node_unclustered(
        :test_node_1,
        %PortConfig{
          proxy_port_transaction: 7678,
          proxy_port_session: 7679,
          session_proxy_ports: [17_100, 17_101, 17_102, 17_103],
          transaction_proxy_ports: [17_104, 17_105, 17_106, 17_107]
        }
      )

    {:ok, peer2, node2} =
      Cluster.start_node_unclustered(
        :test_node_2,
        %PortConfig{
          proxy_port_transaction: 7681,
          proxy_port_session: 7682,
          session_proxy_ports: [18_100, 18_101, 18_102, 18_103],
          transaction_proxy_ports: [18_104, 18_105, 18_106, 18_107]
        }
      )

    Node.connect(node1)
    Node.connect(node2)

    nodes = [node(), node1, node2]

    ports = [
      Application.get_env(:supavisor, :proxy_port_transaction),
      :peer.call(peer1, Application, :get_env, [:supavisor, :proxy_port_transaction]),
      :peer.call(peer2, Application, :get_env, [:supavisor, :proxy_port_transaction])
    ]

    {nodes, ports}
  end

  # Forwards connection request events for this test's tenants from every node. Telemetry handlers run
  # in the emitting ClientHandler, so its logger metadata says whose request it is, which keeps other
  # tests' leftover connections out of the count. Evaluated as a string because the test module is not
  # loaded on the peer nodes.
  defp forward_events(nodes, ref, prefix \\ @tenant_prefix) do
    code = """
    :telemetry.attach(
      {:connection_request_cluster_test, ref},
      [:supavisor, :client, :connection_request, :stop],
      fn _event, _measurements, metadata, _config ->
        project = Logger.metadata()[:project]

        if is_binary(project) and String.starts_with?(project, prefix),
          do: send(pid, {ref, node(), metadata})
      end,
      nil
    )
    """

    for node <- nodes do
      :erpc.call(node, Code, :eval_string, [
        code,
        [pid: self(), ref: ref, prefix: prefix]
      ])
    end
  end

  defp collect(ref, acc \\ []) do
    receive do
      {^ref, node, metadata} -> collect(ref, [{node, metadata} | acc])
    after
      500 -> acc
    end
  end

  @tag cluster: true
  test "a request that is proxied to the pool's node is recorded once" do
    {nodes, ports} = start_nodes()
    db_conf = Application.get_env(:supavisor, Repo)
    ref = make_ref()

    clients_before = Registry.count(Supavisor.Registry.TenantClients)
    forward_events(nodes, ref)
    on_exit(fn -> :telemetry.detach({:connection_request_cluster_test, ref}) end)

    test_pid = self()

    start_conn = fn i, port ->
      id = {:proxy, i, port}

      opts = [
        hostname: db_conf[:hostname],
        port: port,
        database: db_conf[:database],
        password: db_conf[:password],
        username: db_conf[:username] <> "." <> "#{@tenant_prefix}#{i}",
        pool_size: 1,
        after_connect: fn _ -> send(test_pid, :connected) end
      ]

      start_supervised!(Supervisor.child_spec({P, opts}, id: id))
      id
    end

    # Start each pool through one node first. Nodes starting the same pool at once conflict, and
    # syn then stops one of them, which drops that pool's clients.
    [first_port | other_ports] = ports

    first =
      for i <- 1..10 do
        id = start_conn.(i, first_port)
        assert_receive :connected, 15_000
        id
      end

    for i <- 1..10 do
      pool_id =
        Supavisor.id(
          type: :single,
          tenant: "#{@tenant_prefix}#{i}",
          user: db_conf[:username],
          mode: :transaction,
          db: db_conf[:database]
        )

      assert_eventually(20, 100, fn ->
        Enum.all?(nodes, &is_pid(:erpc.call(&1, Supavisor, :get_global_sup, [pool_id])))
      end)
    end

    others = for i <- 1..10, port <- other_ports, do: start_conn.(i, port)
    conns = first ++ others

    try do
      for _ <- others, do: assert_receive(:connected, 15_000)

      assert length(conns) == 30

      # Guards against a vacuous pass: some requests must have been proxied to another node
      proxied =
        for node <- nodes, reduce: 0 do
          acc -> acc + :erpc.call(node, Registry, :count, [Supavisor.Registry.TenantProxyClients])
        end

      assert proxied > 0

      events = collect(ref)

      assert events |> Enum.filter(fn {_, meta} -> meta.outcome == :ok end) |> length() == 30
      assert Enum.filter(events, fn {_, meta} -> meta.outcome == :error end) == []
      assert Enum.filter(events, fn {_, meta} -> meta.mode == :proxy end) == []
    after
      # Leave no client registered on this node for the tests that run after, even on failure
      Enum.each(conns, &stop_supervised!/1)

      wait_until(
        fn -> Registry.count(Supavisor.Registry.TenantClients) <= clients_before end,
        5_000
      )
    end
  end

  # proxy_pool_tenant allows 2 clients
  @tag cluster: true
  test "a limit hit on the pool's node is recorded once when the request is proxied" do
    db_conf = Application.get_env(:supavisor, Repo)
    tenant = "proxy_pool_tenant"
    username = db_conf[:username] <> "." <> tenant

    id =
      Supavisor.id(
        type: :single,
        tenant: tenant,
        user: db_conf[:username],
        mode: :transaction,
        db: db_conf[:database]
      )

    {:ok, _peer, pool_node} = Cluster.start_node()
    Node.connect(pool_node)

    ref = make_ref()
    forward_events([node(), pool_node], ref, tenant)
    on_exit(fn -> :telemetry.detach({:connection_request_cluster_test, ref}) end)

    pool_port = Application.get_env(:supavisor, :secondary_proxy_port)
    proxy_port = Application.get_env(:supavisor, :proxy_port_transaction)

    opts = fn port ->
      [
        hostname: db_conf[:hostname],
        port: port,
        database: db_conf[:database],
        password: db_conf[:password],
        username: username,
        connect_timeout: 5000
      ]
    end

    # Fill the pool through its own node, which also places the pool there
    for i <- 1..2 do
      start_supervised!(
        Supervisor.child_spec({SingleConnection, opts.(pool_port)}, id: {:holder, i})
      )
    end

    assert_eventually(10, 200, fn ->
      case Supavisor.get_global_sup(id) do
        nil -> false
        sup -> node(sup) == pool_node
      end
    end)

    # The client's node is not the pool's node, so the limit is hit on the pool's node
    task =
      Task.async(fn ->
        Process.flag(:trap_exit, true)
        SingleConnection.connect(opts.(proxy_port))
      end)

    assert {:error,
            %Postgrex.Error{
              postgres: %{message: "(EMAXCONN) max client connections reached, limit: 2"}
            }} = Task.await(task)

    errors =
      ref
      |> collect()
      |> Enum.filter(fn {_node, meta} -> meta.outcome == :error end)

    assert [{^pool_node, %{code: "EMAXCONN", fault: :user_limit}}] = errors
  end
end
