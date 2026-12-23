defmodule Supavisor.Protocol.MessageHandlerHelpers do
  @moduledoc """
  Helpers shared by the frontend message handlers that inspect query text.
  """

  require Logger

  alias Supavisor.PgParser

  # Parse time grows with the query's token count, up to about 0.7 ms at 512
  # bytes and 1.3 ms at 1 KB for expression-heavy queries. Larger queries are
  # parsed on a dirty CPU scheduler. Leaking statements are short, so queries
  # over 1 KB are passed through unchecked.
  @max_normal_parse_size 512
  @max_parsed_query_size 1024

  @doc """
  Returns whether a query of `query_size` bytes is too large to be checked.
  """
  @spec too_large?(integer()) :: boolean()
  def too_large?(query_size), do: query_size > @max_parsed_query_size

  @spec warn_too_large(pos_integer()) :: :ok
  def warn_too_large(query_size) do
    warn_skipped(
      "query of #{query_size} bytes, larger than the #{@max_parsed_query_size} byte limit"
    )
  end

  @spec parse_query(binary()) :: {:ok, PgParser.parsed()} | :skip
  def parse_query(query) when byte_size(query) > @max_parsed_query_size do
    warn_too_large(byte_size(query))
    :skip
  end

  def parse_query(query) do
    case parse(query) do
      {:ok, _parsed} = ok ->
        ok

      {:error, :syntax_error} ->
        Logger.debug("Failed to parse query: :syntax_error, query: #{inspect(query)}")
        :skip

      {:error, reason} ->
        warn_skipped(format_reason(reason))
        :skip
    end
  end

  defp warn_skipped(reason),
    do: Logger.warning("skipped transaction mode checks for #{reason}")

  defp parse(query) when byte_size(query) > @max_normal_parse_size,
    do: PgParser.parse_dirty(query)

  defp parse(query), do: PgParser.parse(query)

  defp format_reason(:too_complex),
    do: "query with long runs of operator characters"

  defp format_reason(:invalid_utf8),
    do: "query that is not valid UTF-8, client_encoding other than UTF8 is not supported"
end
