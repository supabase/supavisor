defmodule Supavisor.HandlerHelpers do
  @moduledoc false

  @spec sock_send(Supavisor.sock(), iodata()) :: :ok | {:error, term()}
  def sock_send({mod, sock}, data) do
    mod.send(sock, data)
  end

  @spec sock_close(Supavisor.sock() | nil | {any(), nil}) :: :ok | {:error, term()}
  def sock_close(nil), do: :ok
  def sock_close({_, nil}), do: :ok

  # :ssl.close/1 waits up to 5 s for the peer to close its side, which a backend doesn't do
  # while it runs a statement. A read_write shutdown sends close_notify without waiting, and
  # the close that follows returns at once.
  def sock_close({:ssl, sock}) do
    _ = :ssl.shutdown(sock, :read_write)
    :ssl.close(sock)
  end

  def sock_close({mod, sock}), do: mod.close(sock)

  @spec setopts(Supavisor.sock(), term()) :: :ok | {:error, term()}
  def setopts({mod, sock}, opts) do
    mod = if mod == :gen_tcp, do: :inet, else: mod
    mod.setopts(sock, opts)
  end

  @doc """
  What a client handler reads from a finished TLS handshake, in one call: ssl builds its full
  connection information, session and options included, whichever items are asked for.

  `:group` is the key exchange group: the selected group on TLS 1.3, the named curve on
  TLS 1.2 ECDHE, and `:none` otherwise.
  """
  @spec tls_info(:ssl.sslsocket()) :: {:ok, map()} | {:error, term()}
  def tls_info(sock) do
    items = [:protocol, :selected_cipher_suite, :selected_group, :ecc, :sni_hostname]

    with {:ok, info} <- :ssl.connection_information(sock, items) do
      info = Map.new(info)

      {:ok,
       %{
         protocol: info.protocol,
         selected_cipher_suite: info.selected_cipher_suite,
         group: tls_group(info),
         sni_hostname: info |> Map.get(:sni_hostname) |> sni_to_string()
       }}
    end
  end

  defp tls_group(%{selected_group: group}), do: group
  defp tls_group(%{ecc: {:named_curve, curve}}), do: curve
  defp tls_group(_), do: :none

  defp sni_to_string(nil), do: nil
  defp sni_to_string(sni), do: List.to_string(sni)

  @spec parse_user_info(map) ::
          {:cluster | :single, {String.t() | nil, String.t(), String.t() | nil}}
  def parse_user_info(%{"user" => user, "options" => %{"reference" => ref}} = payload) do
    # TODO: parse ref for cluster
    {:single, {user, ref, payload["database"]}}
  end

  def parse_user_info(%{"user" => user} = payload) do
    db_name = payload["database"]

    case :binary.split(user, ".cluster.") do
      [user] ->
        case :binary.matches(user, ".") do
          [] ->
            {:single, {user, nil, db_name}}

          matches ->
            {pos, 1} = List.last(matches)
            <<name::size(^pos)-binary, ?., external_id::binary>> = user
            {:single, {name, external_id, db_name}}
        end

      [user, tenant] ->
        {:cluster, {user, tenant, db_name}}
    end
  end

  @doc """
  Takes an allow list of CIDR ranges and filtres them for ranges which contain the address
  to test.

  If the IP address of the socket is not found an empty list is returned.

  ## Examples

    iex> Supavisor.HandlerHelpers.filter_cidrs(["0.0.0.0/0", "::/0"], {127, 0, 0, 1})
    ["0.0.0.0/0"]

    iex> Supavisor.HandlerHelpers.filter_cidrs(["71.209.249.38/32"], {71, 209, 249, 39})
    []

    iex> Supavisor.HandlerHelpers.filter_cidrs(["0.0.0.0/0", "::/0"], {8193, 3512, 34211, 0, 0, 35374, 880, 29492})
    ["::/0"]

    iex> Supavisor.HandlerHelpers.filter_cidrs(["0.0.0.0/0", "::/0"], :error)
    []

  """

  @spec filter_cidrs(list(), :inet.ip_address() | any()) :: list()
  def filter_cidrs(allow_list, addr) when is_list(allow_list) and is_tuple(addr) do
    for range <- allow_list,
        range |> InetCidr.parse_cidr!() |> InetCidr.contains?(addr) do
      range
    end
  end

  def filter_cidrs(allow_list, _addr) when is_list(allow_list) do
    []
  end

  @spec addr_from_sock(Supavisor.sock()) :: {:ok, :inet.ip_address()} | {:error, term()}
  def addr_from_sock({:gen_tcp, port}) do
    case :inet.peername(port) do
      {:ok, {family, _}} when family in [:local, :undefined, :unspec] ->
        {:error, {:unsupported_address_family, family}}

      {:ok, {addr, _port}} ->
        {:ok, addr}

      {:error, reason} ->
        {:error, reason}
    end
  end

  def addr_from_sock({:ssl, port}) do
    case :ssl.peername(port) do
      {:ok, {addr, _port}} ->
        {:ok, addr}

      {:error, reason} ->
        {:error, reason}
    end
  end
end
