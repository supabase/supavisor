defmodule Supavisor.ClientHandlerTest do
  use ExUnit.Case, async: true

  alias Supavisor.Protocol.FrontendMessageHandler
  alias Supavisor.Protocol.MessageStreamer
  alias Supavisor.ClientHandler.StartupParams

  require MessageStreamer
  require Supavisor

  @subject Supavisor.ClientHandler

  defp sockpair do
    {:ok, listen} = :gen_tcp.listen(0, mode: :binary, active: false)
    {:ok, {address, port}} = :inet.sockname(listen)
    this = self()
    ref = make_ref()

    spawn(fn ->
      {:ok, recv} = :gen_tcp.accept(listen)
      :gen_tcp.controlling_process(recv, this)
      send(this, {ref, recv})
    end)

    {:ok, send} = :gen_tcp.connect(address, port, mode: :binary, active: false)
    assert_receive {^ref, recv}

    {send, recv}
  end

  describe "TLS alert handling" do
    setup do
      sock =
        {:sslsocket,
         {
           :gen_tcp,
           :some_port,
           :tls_connection,
           [session_id_tracker: :some_pid]
         }, [:some_pid]}

      data = %{
        sock: {:ssl, sock},
        mode: :transaction,
        local: false,
        connection_start: System.monotonic_time()
      }

      {:ok, sock: sock, data: data}
    end

    test "handles fatal TLS alert by terminating", %{sock: sock, data: data} do
      error =
        {:ssl_error, sock,
         {
           :tls_alert,
           {:user_canceled,
            ~c"TLS server: In state connection received CLIENT ALERT: Fatal - User Canceled\n"}
         }}

      assert {:stop, :normal} == @subject.handle_event(:info, error, :busy, data)
    end

    test "handles warning TLS alert by keeping connection alive", %{sock: sock, data: data} do
      error =
        {:ssl_error, sock,
         {
           :tls_alert,
           {:close_notify,
            ~c"TLS server: In state connection received CLIENT ALERT: Warning - Close Notify\n"}
         }}

      assert :keep_state_and_data == @subject.handle_event(:info, error, nil, data)
    end

    test "handles non-alert SSL errors by keeping state", %{sock: sock, data: data} do
      error = {:ssl_error, sock, :some_other_reason}

      assert :keep_state_and_data == @subject.handle_event(:info, error, nil, data)
    end
  end

  describe "waiting for a free client slot" do
    alias Supavisor.Errors.MaxConnectionsError

    setup do
      %{
        exception: MaxConnectionsError.new(:transaction, 2),
        retry_event:
          {:hello,
           %StartupParams{
             type: :single,
             user: "user",
             tenant_or_alias: "tenant",
             db_name: "postgres",
             client_tls: false
           }},
        budget: Application.get_env(:supavisor, :admission_retries)
      }
    end

    test "holds the connection and schedules a retry while budget remains", ctx do
      data = %{admission_retries: 0, id: nil}
      retry_event = ctx.retry_event

      assert {:keep_state, %{admission_retries: 1},
              {{:timeout, :admission_retry}, delay, ^retry_event}} =
               @subject.wait_for_slot_or_terminate(data, retry_event, ctx.exception)

      assert delay > 0
    end

    test "keeps counting retries so the total wait stays bounded", ctx do
      data = %{admission_retries: ctx.budget - 1, id: nil}

      assert {:keep_state, %{admission_retries: retries}, _action} =
               @subject.wait_for_slot_or_terminate(data, ctx.retry_event, ctx.exception)

      assert retries == ctx.budget
    end

    test "sends the original error to the client once the budget is exhausted", ctx do
      {client, server} = sockpair()

      data = %{
        admission_retries: ctx.budget,
        id: nil,
        sock: {:gen_tcp, server},
        mode: :transaction,
        local: false,
        connection_start: System.monotonic_time()
      }

      assert {:stop, :normal} =
               @subject.wait_for_slot_or_terminate(data, ctx.retry_event, ctx.exception)

      assert {:ok, response} = :gen_tcp.recv(client, 0, 1_000)
      assert response =~ "EMAXCONN"
      assert response =~ "max client connections reached"
    end

    test "replays the pending event when the retry timer fires", ctx do
      retry_event = ctx.retry_event

      assert {:keep_state_and_data, {:next_event, :internal, ^retry_event}} =
               @subject.handle_event(
                 {:timeout, :admission_retry},
                 retry_event,
                 :handshake,
                 %{}
               )
    end
  end

  describe "socket DOWN handler" do
    test "handles DOWN message for matching ref" do
      ref = make_ref()

      data = %{
        sock_ref: ref,
        mode: :transaction,
        local: false,
        connection_start: System.monotonic_time()
      }

      assert {:stop, :normal} =
               @subject.handle_event(:info, {:DOWN, ref, :port, self(), :normal}, :idle, data)
    end

    test "ignores DOWN message with non-matching ref" do
      ref = make_ref()
      other_ref = make_ref()
      data = %{sock_ref: ref}

      assert :keep_state_and_data =
               @subject.handle_event(
                 :info,
                 {:DOWN, other_ref, :port, self(), :normal},
                 :idle,
                 data
               )
    end
  end

  describe "ban check" do
    alias Supavisor.ClientHandler.Checks
    alias Supavisor.Errors.TenantBannedError
    alias Supavisor.Tenants.Tenant

    test "returns :ok when tenant is not banned" do
      info = %{tenant: %Tenant{banned_at: nil, ban_reason: nil}}
      assert :ok = Checks.check_tenant_not_banned(info)
    end

    test "returns TenantBannedError for a permanent ban (banned_until nil)" do
      info = %{
        tenant: %Tenant{
          banned_at: ~U[2026-01-01 00:00:00Z],
          ban_reason: "abuse",
          banned_until: nil
        }
      }

      assert {:error, %TenantBannedError{ban_reason: "abuse"}} =
               Checks.check_tenant_not_banned(info)
    end

    test "returns TenantBannedError when banned_until is in the future" do
      future = DateTime.utc_now() |> DateTime.add(3600, :second)

      info = %{
        tenant: %Tenant{
          banned_at: ~U[2026-01-01 00:00:00Z],
          ban_reason: "abuse",
          banned_until: future
        }
      }

      assert {:error, %TenantBannedError{ban_reason: "abuse"}} =
               Checks.check_tenant_not_banned(info)
    end

    test "returns :ok when banned_until is in the past (ban expired)" do
      past = DateTime.utc_now() |> DateTime.add(-3600, :second)

      info = %{
        tenant: %Tenant{
          banned_at: ~U[2026-01-01 00:00:00Z],
          ban_reason: "abuse",
          banned_until: past
        }
      }

      assert :ok = Checks.check_tenant_not_banned(info)
    end

    test "TenantBannedError produces a FATAL postgres error message" do
      error = %TenantBannedError{ban_reason: "billing"}
      postgres_error = TenantBannedError.postgres_error(error)
      assert postgres_error["S"] == "FATAL"
      assert postgres_error["M"] =~ "EBANNED"
      assert postgres_error["M"] =~ "billing"
    end
  end

  describe "startup packet log_level option" do
    test "sets process log level from options" do
      # No tenant in the user name, so the hello handler fails before any DB lookup.
      payload =
        "\x00\x03\x00\x00user\x00log_level_user\x00database\x00postgres\x00options\x00-c log_level=debug\x00\x00"

      bin = <<byte_size(payload) + 4::32, payload::binary>>

      {sock, _recv} = sockpair()

      data = %{
        sock: {:gen_tcp, sock},
        id: nil,
        local: false,
        ssl: false,
        sni_hostname: nil,
        peer_ip: "127.0.0.1",
        mode: :transaction,
        app_name: nil,
        invalid_options: [],
        unknown_options: [],
        connection_start: System.monotonic_time()
      }

      assert {:keep_state_and_data,
              {:next_event, :internal,
               {:hello,
                %StartupParams{
                  type: :single,
                  user: "log_level_user",
                  tenant_or_alias: nil,
                  db_name: "postgres",
                  search_path: nil,
                  jit: false,
                  client_tls: nil,
                  client_ip: nil,
                  app_name: "",
                  log_level: :debug,
                  invalid_options: []
                }} = hello}} =
               @subject.handle_event(:info, {:tcp, sock, bin}, :handshake, data)

      assert {:stop, :normal} = @subject.handle_event(:internal, hello, :handshake, data)
      assert Logger.get_process_level(self()) == :debug
    end
  end

  describe "handle_event/4 :busy message expectation" do
    setup do
      {db_sock, _recv} = sockpair()

      data = %{
        mode: :transaction,
        db_connection: {:pool, self(), {:gen_tcp, db_sock}},
        tenant_feature_flags: %{},
        txn_mode_leak_action: :ignore,
        write_seq: 0,
        tracked_seq: 0,
        stream_state: MessageStreamer.new_stream_state(FrontendMessageHandler)
      }

      {:ok, data: data}
    end

    test "forwards the forwarded messages to the DbHandler in transaction mode", %{data: data} do
      batch =
        <<?Q, 12::32, "SELECT 1">> <> <<?Q, 12::32, "SELECT 2">> <> <<?Q, 12::32, "SELECT 3">>

      assert {:keep_state, _data} =
               @subject.handle_event(:info, {:tcp, :sock, batch}, :busy, data)

      assert_received {:"$gen_cast", {:expect_messages, 1, [?Q, ?Q, ?Q]}}
    end

    test "forwards each write's messages separately", %{data: data} do
      batch = <<?P, 16::32, 0, "select 1", 0, 0, 0>> <> <<?E, 9::32, 0, 0, 0, 0, 200>>

      assert {:keep_state, data} =
               @subject.handle_event(:info, {:tcp, :sock, batch}, :busy, data)

      assert_received {:"$gen_cast", {:expect_messages, 1, [?P, ?E]}}

      assert {:keep_state, _data} =
               @subject.handle_event(:info, {:tcp, :sock, <<?S, 4::32>>}, :busy, data)

      assert_received {:"$gen_cast", {:expect_messages, 2, [?S]}}
    end

    test "announces a write without tracked messages", %{data: data} do
      data = %{data | write_seq: 4, tracked_seq: 2}

      assert {:keep_state, data} =
               @subject.handle_event(:info, {:tcp, :sock, <<?d, 6::32, "1\n">>}, :busy, data)

      assert data.write_seq == 5
      assert data.tracked_seq == 2
      assert_received {:"$gen_cast", {:expect_messages, 5, []}}
    end

    test "forwards the forwarded messages to the DbHandler in session mode", %{data: data} do
      data = %{data | mode: :session}

      batch = <<?Q, 12::32, "SELECT 1">> <> <<?Q, 12::32, "SELECT 2">>

      assert {:keep_state, _data} =
               @subject.handle_event(:info, {:tcp, :sock, batch}, :busy, data)

      assert_received {:"$gen_cast", {:expect_messages, 1, [?Q, ?Q]}}
    end

    test "does not send an expectation in proxy mode", %{data: data} do
      data = %{data | mode: :proxy}

      batch = <<?Q, 12::32, "SELECT 1">> <> <<?Q, 12::32, "SELECT 2">>

      assert {:keep_state, _data} =
               @subject.handle_event(:info, {:tcp, :sock, batch}, :busy, data)

      refute_received {:"$gen_cast", {:expect_messages, _write_seq, _tags}}
    end
  end

  describe "handle_event/4 :busy backend_synced" do
    setup do
      {db_sock, _recv} = sockpair()
      db_pid = fake_db_handler(:ok)

      data = %{
        mode: :transaction,
        db_connection: {self(), db_pid, {:gen_tcp, db_sock}},
        write_seq: 3,
        tracked_seq: 3,
        stream_state: MessageStreamer.new_stream_state(FrontendMessageHandler),
        local: true,
        stats: %{},
        query_start: System.monotonic_time(),
        heartbeat_interval: 0,
        idle_timeout: 0,
        id:
          Supavisor.id(
            type: :single,
            tenant: "tenant",
            user: "user",
            mode: :transaction,
            db: "postgres"
          )
      }

      {:ok, data: data, db_pid: db_pid}
    end

    test "releases the DbHandler and checks it in when it caught up with the latest write", %{
      data: data,
      db_pid: db_pid
    } do
      assert {:next_state, :idle, data, _actions} =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)

      assert data.db_connection == nil
      assert_received {:released, 3}
      assert_received {:"$gen_cast", {:checkin, ^db_pid}}
    end

    test "releases the DbHandler when only untracked writes followed", %{
      data: data,
      db_pid: db_pid
    } do
      data = %{data | write_seq: 5}

      assert {:next_state, :idle, data, _actions} =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)

      assert data.db_connection == nil
      assert_received {:released, 5}
      assert_received {:"$gen_cast", {:checkin, ^db_pid}}
    end

    test "doesn't check in a DbHandler that refused the release", %{data: data} do
      db_pid = fake_db_handler({:error, :write_seq_mismatch})
      {pool, _db_pid, db_sock} = data.db_connection
      data = %{data | db_connection: {pool, db_pid, db_sock}}

      assert {:next_state, :idle, data, _actions} =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)

      assert data.db_connection == nil
      assert_received {:released, 3}
      refute_received {:"$gen_cast", {:checkin, _db_pid}}
    end

    test "doesn't check in a DbHandler that exited", %{data: data} do
      {db_pid, ref} = spawn_monitor(fn -> :ok end)
      assert_receive {:DOWN, ^ref, :process, ^db_pid, :normal}
      {pool, _db_pid, db_sock} = data.db_connection
      data = %{data | db_connection: {pool, db_pid, db_sock}}

      assert {:next_state, :idle, data, _actions} =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)

      assert data.db_connection == nil
      refute_received {:"$gen_cast", {:checkin, _db_pid}}
    end

    test "stays busy when a later write is still in flight", %{data: data} do
      assert :keep_state_and_data =
               @subject.handle_event(:cast, {:backend_synced, 2}, :busy, data)

      refute_received {:released, _write_seq}
      refute_received {:"$gen_cast", {:checkin, _db_pid}}
    end

    test "stays busy while a message is partly forwarded", %{data: data} do
      stream_state = MessageStreamer.stream_state(data.stream_state, in_flight_pkt: {?d, 10})
      data = %{data | stream_state: stream_state}

      assert :keep_state_and_data =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)

      refute_received {:released, _write_seq}
      refute_received {:"$gen_cast", {:checkin, _db_pid}}
    end

    test "stays busy in session mode while a message is partly forwarded", %{data: data} do
      stream_state = MessageStreamer.stream_state(data.stream_state, in_flight_pkt: {?d, 10})
      data = %{data | mode: :session, stream_state: stream_state}

      assert :keep_state_and_data =
               @subject.handle_event(:cast, {:backend_synced, 3}, :busy, data)
    end
  end

  describe "password caching after authentication" do
    alias Supavisor.ClientAuthentication
    alias Supavisor.ClientAuthentication.{RefreshLimiter, ValidationSecrets}
    alias Supavisor.ClientHandler.{AuthMethods, Data}
    alias Supavisor.Errors.WrongPasswordError
    alias Supavisor.Secrets.PasswordSecrets
    alias Supavisor.Tenants.{Tenant, User}

    # Stands in for the tenant's JIT API, granting the requested role to any token.
    defmodule JitApiStub do
      @behaviour Plug
      import Plug.Conn

      def init(opts), do: opts

      def call(conn, _opts) do
        {:ok, body, conn} = read_body(conn)
        %{"role" => role} = Jason.decode!(body)

        conn
        |> put_resp_content_type("application/json")
        |> send_resp(200, Jason.encode!(%{"user_role" => %{"role" => role}}))
      end
    end

    @db_user "postgres"
    @db_password "database-password"
    @token "sbp_0000000000000000000000000000000000000000"

    setup do
      ref = :"jit_api_stub_#{System.unique_integer([:positive])}"

      start_supervised!(
        {Plug.Cowboy, scheme: :http, plug: JitApiStub, options: [port: 0, ref: ref]}
      )

      tenant_id = "password_caching_tenant_#{System.unique_integer([:positive])}"

      id =
        Supavisor.id(
          type: :single,
          tenant: tenant_id,
          user: @db_user,
          mode: :transaction,
          db: "postgres",
          search_path: nil,
          upstream_tls: true
        )

      # As fetched through auth_query: SASL secrets only, no cleartext password.
      %ValidationSecrets{sasl_secrets: sasl_secrets} =
        ValidationSecrets.from_password_secrets(%PasswordSecrets{
          user: @db_user,
          password: @db_password
        })

      ClientAuthentication.put_validation_secrets(
        tenant_id,
        @db_user,
        ValidationSecrets.from_sasl_secrets(sasl_secrets)
      )

      on_exit(fn -> ClientAuthentication.invalidate_local(tenant_id, @db_user) end)

      # Use up the refresh budget, so wrong passwords don't trigger an auth_query.
      for _ <- 1..3, do: RefreshLimiter.check(id)

      info = %{
        tenant: %Tenant{
          external_id: tenant_id,
          require_user: false,
          use_jit: true,
          jit_api_url: "http://127.0.0.1:#{:ranch.get_port(ref)}/jit"
        },
        user: %User{db_user: "manager", db_password: "manager", is_manager: true}
      }

      {client, server} = sockpair()

      data = %Data{
        id: id,
        tenant: tenant_id,
        user: @db_user,
        sock: {:gen_tcp, server},
        peer_ip: "127.0.0.1",
        local: false,
        # Skips the pool's upstream secrets, as no pool is running
        mode: :proxy,
        log_connections: false,
        connection_start: System.monotonic_time(),
        connection_params: %Supavisor.ConnectionParameters{
          host: ~c"127.0.0.1",
          port: 5432,
          ip_version: :inet,
          database: "postgres"
        }
      }

      %{
        client: client,
        data: data,
        tenant_id: tenant_id,
        jit_context: AuthMethods.Jit.new_context(info, id, "127.0.0.1"),
        password_context: AuthMethods.Password.new_context(info, id)
      }
    end

    test "a JIT token isn't cached, so it can't be used as a regular password", ctx do
      assert {:next_state, :connecting, _data, _actions} =
               authenticate(%{ctx.data | auth_context: ctx.jit_context}, @token)

      assert {:ok, %ValidationSecrets{password_secrets: nil}} =
               ClientAuthentication.get_validation_secrets(ctx.tenant_id, @db_user)

      assert {:error, %WrongPasswordError{}} =
               AuthMethods.Password.handle_password(
                 ctx.password_context,
                 password_message(@token)
               )
    end

    test "a password checked against the validation secrets is cached", ctx do
      assert {:next_state, :connecting, _data, _actions} =
               authenticate(%{ctx.data | auth_context: ctx.password_context}, @db_password)

      assert {:ok, %ValidationSecrets{password_secrets: %PasswordSecrets{password: @db_password}}} =
               ClientAuthentication.get_validation_secrets(ctx.tenant_id, @db_user)
    end

    defp authenticate(data, password) do
      @subject.handle_event(
        :info,
        {:tcp, elem(data.sock, 1), password_message(password)},
        :auth_password_wait,
        data
      )
    end

    defp password_message(password),
      do: <<?p, byte_size(password) + 5::32, password::binary, 0>>
  end

  # Stands in for a DbHandler, answering one release with `reply` and reporting it.
  defp fake_db_handler(reply) do
    test = self()

    spawn_link(fn ->
      receive do
        {:"$gen_call", from, {:release, write_seq}} ->
          send(test, {:released, write_seq})
          :gen_statem.reply(from, reply)
      end

      Process.sleep(:infinity)
    end)
  end
end
