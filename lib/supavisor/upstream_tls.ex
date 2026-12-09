defmodule Supavisor.UpstreamTLS do
  @moduledoc """
  Hostname verification of the upstream (database) TLS certificate.

  The certificate chain is always verified when `upstream_verify` is `:peer`.
  The hostname check is controlled by the `:upstream_tls_hostname_check`
  application env (`UPSTREAM_TLS_HOSTNAME_CHECK`):

    * `:off` - don't check the hostname.
    * `:warn` - check it during the handshake, log a warning and emit
      `[:supavisor, :upstream_tls, :hostname_mismatch]` on mismatch, but keep
      the connection.
    * `:enforce` - let `:ssl` reject the handshake on mismatch. The data path
      (`Supavisor.DbHandler`) also logs the rejection, see `maybe_log_rejection/3`.
  """

  require Logger

  @type mode :: :off | :warn | :enforce

  defp mode, do: Application.fetch_env!(:supavisor, :upstream_tls_hostname_check)

  @doc """
  The name the upstream certificate is expected to match: the tenant's SNI
  hostname, falling back to the DB host. Use it for both the `:ssl`
  `server_name_indication` option and `ssl_opts/2`, so the two can't drift.
  """
  @spec reference_host(
          String.t() | charlist() | nil,
          String.t() | charlist() | :inet.ip_address()
        ) :: charlist()
  def reference_host(sni_hostname, db_host), do: to_host(sni_hostname || db_host)

  defp to_host(ip) when is_tuple(ip), do: :inet.ntoa(ip)
  defp to_host(host), do: to_charlist(host)

  @doc """
  Extra `:ssl` options for the hostname check, to be merged into the
  `verify_peer` options. `host` is the `reference_host/2`, `metadata` is added
  to the warning and the telemetry event.

    * `:enforce` adds nothing, so `:ssl` applies its default check.
    * `:off` replaces the name matching with one that always succeeds.
    * `:warn` hooks into the check, see `report_mismatch/3`.
  """
  @spec ssl_opts(charlist(), keyword()) :: keyword()
  def ssl_opts(host, metadata \\ []) do
    case mode() do
      :enforce ->
        []

      :warn ->
        # The callback runs in the `:ssl` process, so capture the metadata here.
        log_metadata = Keyword.merge(Logger.metadata(), metadata)

        [
          customize_hostname_check: [
            fail_callback: &report_mismatch(&1, host, metadata, log_metadata)
          ]
        ]

      :off ->
        [customize_hostname_check: [match_fun: fn _, _ -> true end]]
    end
  end

  # `fail_callback` of `:public_key.pkix_verify_hostname/3`.
  #
  # `:public_key` calls it for every presented name (SAN) that doesn't match
  # the reference host, and it does so while it is still walking the names. It
  # can therefore fire for the first name even though a later one matches, so
  # we can't treat a call as a mismatch. Instead we verify the whole certificate
  # ourselves, with no callback, and only report when no name matches.
  #
  # The return value decides the outcome of the check: `true` accepts the
  # certificate and stops the check at once, so no further names are tried and
  # the callback isn't called again. That is what makes this report at most
  # once per handshake, and what keeps the connection open in `:warn` mode.
  defp report_mismatch(cert, host, metadata, log_metadata) do
    if not :public_key.pkix_verify_hostname(cert, [reference_id(host)]) do
      Logger.warning(mismatch_message(host), log_metadata)

      :telemetry.execute(
        [:supavisor, :upstream_tls, :hostname_mismatch],
        %{count: 1},
        Map.new(metadata)
      )
    end

    true
  end

  @doc """
  Logs, as an error, a handshake failure caused by the hostname check. Meant
  for callers that get the `:ssl.connect/3` result, in `:enforce` mode, where
  `:ssl` rejects the handshake without telling us the expected host. Uses the
  same message as the `:warn` mode warning. Any other `reason`, or any other
  mode, is ignored.
  """
  @spec maybe_log_rejection(term(), charlist() | String.t(), keyword()) :: :ok
  def maybe_log_rejection(reason, host, metadata \\ []) do
    if mode() == :enforce and hostname_check_failed?(reason) do
      Logger.error(mismatch_message(host), metadata)
    end

    :ok
  end

  # `:ssl` reports the failure as
  # `{:tls_alert, {:bad_certificate, ~c"... {bad_cert,{hostname_check_failed,..."}}`.
  defp hostname_check_failed?({:tls_alert, {:bad_certificate, details}})
       when is_list(details) or is_binary(details) do
    details |> IO.chardata_to_string() |> String.contains?("hostname_check_failed")
  end

  defp hostname_check_failed?(_), do: false

  defp mismatch_message(host), do: "Upstream TLS certificate does not match host #{host}"

  defp reference_id(host) do
    case :inet.parse_address(host) do
      {:ok, ip} -> {:ip, ip}
      _ -> {:dns_id, host}
    end
  end
end
