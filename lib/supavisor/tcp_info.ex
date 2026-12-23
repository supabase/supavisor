defmodule Supavisor.TCPInfo do
  @moduledoc """
  The Linux kernel's statistics for a TCP connection: `struct tcp_info`, from `linux/tcp.h`.

  Fields keep their kernel names, without the `tcpi_` prefix, and their kernel units.
  """

  # getsockopt level and option, which inet has no names for
  @ipproto_tcp 6
  @tcp_info 11

  # Bytes to read: up to the end of the last field in parse/1
  @size 152

  # What the kernel reports as min_rtt before it has any RTT sample
  @no_min_rtt 0xFFFFFFFF

  @typedoc """
    * `:rtt` - smoothed RTT estimate, in microseconds
    * `:min_rtt` - lowest recent RTT sample, in microseconds, or `nil` without samples. Unlike
      `:rtt`, a delayed ACK doesn't raise it
    * `:total_retrans` - segments retransmitted since the connection started
  """
  @type t :: %{
          rtt: non_neg_integer(),
          min_rtt: non_neg_integer() | nil,
          total_retrans: non_neg_integer()
        }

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

  # The kernel only adds fields at the end of the struct, so these offsets don't change.
  defp parse(<<
         _::binary-size(68),
         rtt::native-32,
         _::binary-size(28),
         total_retrans::native-32,
         _::binary-size(44),
         min_rtt::native-32
       >>) do
    %{rtt: rtt, min_rtt: parse_min_rtt(min_rtt), total_retrans: total_retrans}
  end

  defp parse_min_rtt(@no_min_rtt), do: nil
  defp parse_min_rtt(min_rtt), do: min_rtt
end
