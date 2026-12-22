defmodule Supavisor.TCPInfo do
  @moduledoc """
  The Linux kernel's statistics for a TCP connection: `struct tcp_info`, from `linux/tcp.h`.

  Fields keep their kernel names, without the `tcpi_` prefix, and their kernel units. Times such as
  `rtt` and `rttvar` are in microseconds, the `last_*` ones in milliseconds.
  """

  # getsockopt level and option, which inet has no names for
  @ipproto_tcp 6
  @tcp_info 11

  # Name and size in bits, in the kernel's order. The kernel only adds fields at the end of the
  # struct, so later ones can be read by continuing this list without gaps.
  @fields [
    state: 8,
    ca_state: 8,
    retransmits: 8,
    probes: 8,
    backoff: 8,
    options: 8,
    wscale: 8,
    flags: 8,
    rto: 32,
    ato: 32,
    snd_mss: 32,
    rcv_mss: 32,
    unacked: 32,
    sacked: 32,
    lost: 32,
    retrans: 32,
    fackets: 32,
    last_data_sent: 32,
    last_ack_sent: 32,
    last_data_recv: 32,
    last_ack_recv: 32,
    pmtu: 32,
    rcv_ssthresh: 32,
    rtt: 32,
    rttvar: 32,
    snd_ssthresh: 32,
    snd_cwnd: 32,
    advmss: 32,
    reordering: 32,
    rcv_rtt: 32,
    rcv_space: 32,
    total_retrans: 32
  ]
  @size @fields |> Keyword.values() |> Enum.sum() |> div(8)

  @type t :: %{atom() => non_neg_integer()}

  @doc """
  Reads the statistics of an open socket.

  Returns `{:error, :unsupported}` on systems other than Linux.
  """
  @spec get(Supavisor.sock()) :: {:ok, t()} | {:error, term()}
  def get(sock) do
    with {:unix, :linux} <- :os.type(),
         {:ok, [{:raw, @ipproto_tcp, @tcp_info, binary}]} <-
           getopts(sock, [{:raw, @ipproto_tcp, @tcp_info, @size}]) do
      {:ok, parse(binary)}
    else
      {:error, reason} -> {:error, reason}
      # Another OS, or `{:ok, []}`: getopts leaves out options it could not read.
      _ -> {:error, :unsupported}
    end
  end

  defp getopts({:gen_tcp, sock}, opts), do: :inet.getopts(sock, opts)
  defp getopts({:ssl, sock}, opts), do: :ssl.getopts(sock, opts)

  defp parse(binary) do
    {fields, <<>>} =
      Enum.map_reduce(@fields, binary, fn {name, size}, binary ->
        <<value::native-size(^size), rest::binary>> = binary
        {{name, value}, rest}
      end)

    Map.new(fields)
  end
end
