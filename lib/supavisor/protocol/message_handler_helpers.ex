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
  Returns `:skip`, with a warning, if a query of `query_size` bytes is too large to be checked.
  """
  @spec check_query_size(integer()) :: :ok | :skip
  def check_query_size(query_size) when query_size > @max_parsed_query_size do
    warn_skipped(
      "query of #{query_size} bytes, larger than the #{@max_parsed_query_size} byte limit"
    )

    :skip
  end

  def check_query_size(_query_size), do: :ok

  @doc """
  Like `check_query_size/1`, for the null-terminated query `binary` starts with, which may be
  incomplete. Returns `:incomplete` if it can't tell yet.
  """
  @spec check_query_start(binary()) :: :ok | :skip | :incomplete
  def check_query_start(binary) do
    # Only looks for the terminator where it can still be.
    scope = {0, min(byte_size(binary), @max_parsed_query_size + 1)}

    case :binary.match(binary, <<0>>, scope: scope) do
      {_pos, 1} ->
        :ok

      :nomatch when byte_size(binary) <= @max_parsed_query_size ->
        :incomplete

      :nomatch ->
        warn_skipped("query larger than the #{@max_parsed_query_size} byte limit")
        :skip
    end
  end

  @spec parse_query(binary()) :: {:ok, PgParser.parsed()} | :skip
  def parse_query(query) do
    with :ok <- check_query_size(byte_size(query)), do: do_parse_query(query)
  end

  defp do_parse_query(query) do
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
