defmodule Supavisor.UpstreamTLSTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Supavisor.{AuthQuery, ConnectionParameters, DbHandler, Helpers, UpstreamTLS}
  alias Supavisor.Tenants.Tenant

  @event [:supavisor, :upstream_tls, :hostname_mismatch]
  @mismatch "does not match host"
  # OID of the subjectAltName certificate extension
  @san_oid {2, 5, 29, 17}

  @callers [
    auth_query: :auth_query,
    db_handler: :db_handler,
    credentials_check: :credentials_check
  ]

  setup do
    prev = Application.get_env(:supavisor, :upstream_tls_hostname_check)
    prev_ca = Application.get_env(:supavisor, :global_upstream_ca)
    Application.put_env(:supavisor, :global_upstream_ca, nil)

    on_exit(fn ->
      restore_env(:upstream_tls_hostname_check, prev)
      restore_env(:global_upstream_ca, prev_ca)
    end)
  end

  defp restore_env(key, nil), do: Application.delete_env(:supavisor, key)
  defp restore_env(key, value), do: Application.put_env(:supavisor, key, value)

  defp put_mode(mode), do: Application.put_env(:supavisor, :upstream_tls_hostname_check, mode)

  describe "reference_host/2" do
    test "prefers the SNI hostname and returns a charlist" do
      assert UpstreamTLS.reference_host("sni.example.com", "db.example.com") ==
               ~c"sni.example.com"

      assert UpstreamTLS.reference_host(nil, "db.example.com") == ~c"db.example.com"
      assert UpstreamTLS.reference_host(~c"sni.example.com", "db") == ~c"sni.example.com"
    end

    test "accepts an IP address tuple as the DB host" do
      assert UpstreamTLS.reference_host(nil, {10, 0, 0, 1}) == ~c"10.0.0.1"
      assert UpstreamTLS.reference_host(nil, {0, 0, 0, 0, 0, 0, 0, 1}) == ~c"::1"
      assert UpstreamTLS.reference_host("sni.example.com", {10, 0, 0, 1}) == ~c"sni.example.com"
    end
  end

  describe "ssl_opts/2 with a DNS name host" do
    test "warn mode logs with the caller's logger metadata" do
      put_mode(:warn)
      Logger.metadata(project: "proj", user: "usr")

      log =
        capture_log([metadata: [:project, :user]], fn ->
          assert {:ok, _} = connect(["a.example.com"], "db.example.com")
        end)

      assert log =~ "project=proj"
      assert log =~ "user=usr"
      assert log =~ @mismatch
    end

    test "warn mode keeps the connection and reports a mismatch once" do
      put_mode(:warn)
      ref = :telemetry_test.attach_event_handlers(self(), [@event])

      log =
        capture_log(fn ->
          assert {:ok, _} = connect(["a.example.com", "b.example.com"], "db.example.com")
        end)

      assert log =~ "does not match host db.example.com"
      assert length(Regex.scan(~r/does not match host/, log)) == 1
      assert_receive {@event, ^ref, _, %{host: "db.example.com"}}
      refute_receive {@event, ^ref, _, _}
    end

    test "warn mode is silent when a later SAN matches" do
      put_mode(:warn)
      ref = :telemetry_test.attach_event_handlers(self(), [@event])

      log =
        capture_log(fn ->
          assert {:ok, _} = connect(["a.example.com", "db.example.com"], "db.example.com")
        end)

      refute log =~ @mismatch
      refute_receive {@event, ^ref, _, _}
    end

    test "off mode keeps the connection and stays silent" do
      put_mode(:off)
      ref = :telemetry_test.attach_event_handlers(self(), [@event])

      log =
        capture_log(fn ->
          assert {:ok, _} = connect(["a.example.com"], "db.example.com")
        end)

      refute log =~ @mismatch
      refute_receive {@event, ^ref, _, _}
    end

    test "enforce mode rejects a mismatch and accepts a match" do
      put_mode(:enforce)
      assert {:error, _} = connect(["a.example.com"], "db.example.com")
      assert {:ok, _} = connect(["db.example.com"], "db.example.com")
    end
  end

  describe "ssl_opts/2 with an IP address host" do
    test "warn mode is silent when an iPAddress SAN matches" do
      put_mode(:warn)
      ref = :telemetry_test.attach_event_handlers(self(), [@event])

      log =
        capture_log(fn ->
          assert {:ok, _} = connect([{:ip, {127, 0, 0, 1}}], "127.0.0.1")
        end)

      refute log =~ @mismatch
      refute_receive {@event, ^ref, _, _}
    end

    test "warn mode reports when no iPAddress SAN matches" do
      put_mode(:warn)
      ref = :telemetry_test.attach_event_handlers(self(), [@event])

      log =
        capture_log(fn ->
          assert {:ok, _} = connect([{:ip, {10, 0, 0, 1}}], "127.0.0.1")
        end)

      assert log =~ "does not match host 127.0.0.1"
      assert_receive {@event, ^ref, _, %{host: "127.0.0.1"}}
    end

    test "enforce mode rejects a mismatch and accepts a match" do
      put_mode(:enforce)
      assert {:error, _} = connect([{:ip, {10, 0, 0, 1}}], "127.0.0.1")
      assert {:ok, _} = connect([{:ip, {127, 0, 0, 1}}], "127.0.0.1")
    end
  end

  describe "maybe_log_rejection/3" do
    @message "Upstream TLS certificate does not match host db.example.com"

    test "logs a hostname mismatch as an error in enforce mode" do
      put_mode(:enforce)
      assert {:error, reason} = connect(["other.example.com"], "db.example.com")

      log =
        capture_log([level: :error], fn ->
          assert :ok = UpstreamTLS.maybe_log_rejection(reason, "db.example.com")
        end)

      assert log =~ @message

      refute capture_log([level: :critical], fn ->
               UpstreamTLS.maybe_log_rejection(reason, "db.example.com")
             end) =~ @mismatch
    end

    test "uses the same message as the warn mode warning" do
      put_mode(:warn)

      warn_log =
        capture_log(fn ->
          assert {:ok, _} = connect(["other.example.com"], "db.example.com")
        end)

      put_mode(:enforce)
      assert {:error, reason} = connect(["other.example.com"], "db.example.com")
      error_log = capture_log(fn -> UpstreamTLS.maybe_log_rejection(reason, "db.example.com") end)

      assert warn_log =~ @message
      assert error_log =~ @message
    end

    test "logs a mismatch against an iPAddress SAN" do
      put_mode(:enforce)
      assert {:error, reason} = connect([{:ip, {10, 0, 0, 1}}], "127.0.0.1")

      log = capture_log(fn -> UpstreamTLS.maybe_log_rejection(reason, "127.0.0.1") end)

      assert log =~ "does not match host 127.0.0.1"
    end

    test "logs a certificate without SANs" do
      put_mode(:enforce)

      # Shape taken from `path_validation_alert/3` in OTP's ssl_handshake.erl,
      # `pkix_test_data/1` can't build a certificate without SANs.
      reason =
        {:tls_alert,
         {:bad_certificate,
          ~c"TLS client: In state certify generated CLIENT ALERT: Fatal - Bad Certificate\n " ++
            ~c"{bad_cert,{hostname_check_failed,missing_subject_altnames}}"}}

      log = capture_log(fn -> UpstreamTLS.maybe_log_rejection(reason, "db.example.com") end)

      assert log =~ @message
    end

    test "logs nothing in warn and off modes" do
      put_mode(:enforce)
      assert {:error, reason} = connect(["other.example.com"], "db.example.com")

      for mode <- [:warn, :off] do
        put_mode(mode)

        refute capture_log(fn ->
                 UpstreamTLS.maybe_log_rejection(reason, "db.example.com")
               end) =~ @mismatch
      end
    end

    test "ignores other handshake failures" do
      put_mode(:enforce)

      reasons = [
        {:tls_alert, {:unknown_ca, ~c"TLS client: In state certify generated CLIENT ALERT"}},
        {:tls_alert, {:bad_certificate, ~c"{bad_cert,invalid_signature}"}},
        :closed,
        :timeout,
        :ssl_not_available,
        {:options, {:cacerts, []}}
      ]

      for reason <- reasons do
        refute capture_log(fn ->
                 assert :ok = UpstreamTLS.maybe_log_rejection(reason, "db.example.com")
               end) =~ @mismatch
      end
    end
  end

  # Each caller builds its own upstream `:ssl` options. These check the
  # wiring (reference host, merged hostname check options) per caller; the
  # behaviour of the check itself is covered above.
  for {name, caller} <- @callers do
    describe "#{name}" do
      test "uses the SNI hostname as the reference" do
        opts = ssl_options(unquote(caller), sni: "db.example.com", verify: :peer)
        assert opts[:server_name_indication] == ~c"db.example.com"
      end

      test "falls back to the DB host when there is no SNI hostname" do
        opts = ssl_options(unquote(caller), sni: nil, verify: :peer)
        assert opts[:server_name_indication] == ~c"db.internal"
      end

      test "merges the hostname check options of the configured mode" do
        put_mode(:warn)
        opts = ssl_options(unquote(caller), verify: :peer)
        assert [fail_callback: fun] = opts[:customize_hostname_check]
        assert is_function(fun, 1)

        put_mode(:off)
        opts = ssl_options(unquote(caller), verify: :peer)
        assert [match_fun: fun] = opts[:customize_hostname_check]
        assert is_function(fun, 2)

        put_mode(:enforce)
        opts = ssl_options(unquote(caller), verify: :peer)
        refute Keyword.has_key?(opts, :customize_hostname_check)
      end

      test "verifies the peer certificate chain" do
        opts = ssl_options(unquote(caller), verify: :peer)
        assert opts[:verify] == :verify_peer
        assert opts[:cacerts] == ["ca"]
      end

      test "doesn't verify or check hostnames without upstream_verify peer" do
        put_mode(:enforce)
        opts = ssl_options(unquote(caller), verify: nil)
        assert opts[:verify] == :verify_none
        refute Keyword.has_key?(opts, :server_name_indication)
        refute Keyword.has_key?(opts, :customize_hostname_check)
      end
    end
  end

  defp ssl_options(:auth_query, opts) do
    AuthQuery.build_ssl_options(%Tenant{
      db_host: "db.internal",
      sni_hostname: opts[:sni],
      upstream_ssl: opts[:ssl] != false,
      upstream_verify: opts[:verify],
      upstream_tls_ca: "ca"
    })
  end

  defp ssl_options(:db_handler, opts) do
    DbHandler.ssl_options(%ConnectionParameters{
      host: ~c"db.internal",
      port: 5432,
      ip_version: :inet,
      database: "postgres",
      sni_hostname: opts[:sni] && to_charlist(opts[:sni]),
      upstream_verify: opts[:verify],
      upstream_tls_ca: "ca"
    })
  end

  defp ssl_options(:credentials_check, opts) do
    Helpers.upstream_ssl_opts(%{
      "db_host" => "db.internal",
      "sni_hostname" => opts[:sni],
      "upstream_ssl" => opts[:ssl] != false,
      "upstream_verify" => opts[:verify] && to_string(opts[:verify]),
      "upstream_tls_ca" => "ca"
    })
  end

  defp san_entry({:ip, ip}), do: {:iPAddress, Tuple.to_list(ip)}
  defp san_entry(name), do: {:dNSName, to_charlist(name)}

  defp rsa_key, do: :public_key.generate_key({:rsa, 2048, 65_537})

  # Handshakes with a local TLS server whose cert carries `sans` and returns
  # the result of `:ssl.connect/3` with the options built for `host`.
  defp connect(sans, host) do
    %{server_config: server_config, client_config: client_config} =
      :public_key.pkix_test_data(%{
        server_chain: %{
          root: [key: rsa_key()],
          peer: [
            key: rsa_key(),
            extensions: [
              # a client that doesn't understand a critical extension would have to reject the cert
              {:Extension, @san_oid, _critical? = false, Enum.map(sans, &san_entry/1)}
            ]
          ]
        },
        client_chain: %{root: [key: rsa_key()], peer: [key: rsa_key()]}
      })

    versions = [versions: [:"tlsv1.3"]]
    {:ok, lsock} = :ssl.listen(0, versions ++ server_config)
    {:ok, {_, port}} = :ssl.sockname(lsock)

    spawn_link(fn ->
      {:ok, t} = :ssl.transport_accept(lsock)
      :ssl.handshake(t)
      Process.sleep(500)
    end)

    sni = UpstreamTLS.reference_host(nil, host)

    opts =
      versions ++
        [
          verify: :verify_peer,
          cacerts: client_config[:cacerts],
          server_name_indication: sni
        ] ++ UpstreamTLS.ssl_opts(sni, host: host)

    :ssl.connect(~c"localhost", port, opts)
  end
end
