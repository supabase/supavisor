defmodule Supavisor.Protocol.FrontendMessageHandler do
  @moduledoc """
  Handles PostgreSQL frontend messages.

  - Parse (P), Bind (B), Close (C), Describe (D): PreparedStatements
  - Simple Query (Q), Execute (E), Sync (S), FunctionCall (F), CopyDone (c), CopyFail (f):
    forwarded unchanged

  Parse (P) and Simple Query (Q) messages are validated before being handled,
  rejecting statements that leave session state behind and prepared statement
  commands when the tenant has those checks enabled.

  It also records the messages forwarded in each write, so the DbHandler can follow the
  backend through them (see `Supavisor.Protocol.BackendConnection`). Prepared statement
  packets are recorded as `{:ps, tag}`, since the DbHandler decides what is sent for them.

  A message that arrives over several reads is held until complete only if an enabled
  feature reads its payload: prepared statements for P, C and D, and the checks above for
  P and Q. Otherwise it is forwarded as it arrives, without being handled, and recorded in
  the write that completes it, as a held message would be.

  A Parse that would be held is rejected as soon as its length is known if it's over
  `@max_buffered_parse_size`, and so is a Close or Describe with a name that's too long. A Query
  too large to be checked is forwarded as it arrives.

  A Bind can carry megabytes of parameters, but prepared statements only need the names it
  starts with. So it is held just until those arrive. If it uses a named statement, what
  arrived so far is handled as a prepared statement packet, recorded in that same write since
  that's the one the DbHandler decides on, and the rest is forwarded as it arrives.
  """

  @behaviour Supavisor.Protocol.MessageHandler

  alias Supavisor.Errors.MessageTooLargeError
  alias Supavisor.Protocol.BackendConnection
  alias Supavisor.Protocol.MessageHandlerHelpers
  alias Supavisor.Protocol.ParseMessageHandler
  alias Supavisor.Protocol.PreparedStatements
  alias Supavisor.Protocol.SimpleQueryHandler

  @max_buffered_parse_size 50_000_000

  @impl true
  def handled_message_types, do: [?P, ?B, ?C, ?D, ?E, ?Q, ?S, ?F, ?c, ?f]

  @impl true
  def init_state do
    %{
      prepared_statements: PreparedStatements.init_storage(),
      forwarded: [],
      # Prepared statements feature flag:
      translate?: true,
      # Tenant's txn_mode_leak_action field:
      leak_action: :ignore,
      # Rejection of PREPARE/EXECUTE/DEALLOCATE on the simple query protocol.
      # Costs a full parse of every simple query, so it is opt-in via the
      # check_simple_query_prepare feature flag.
      check_simple_query_prepare?: false
    }
  end

  @doc """
  Returns the messages forwarded since the last call, in order, and clears them.
  """
  @spec take_forwarded(map()) :: {[BackendConnection.write_tag()], map()}
  def take_forwarded(state), do: {Enum.reverse(state.forwarded), %{state | forwarded: []}}

  # A message whose payload no enabled feature reads is forwarded as it arrives, so a large
  # one isn't held in memory whole.
  @impl true
  def handle_partial(%{translate?: true} = state, ?B, len, partial_payload) do
    case PreparedStatements.check_bind_names(partial_payload) do
      :ok -> stream_bind(state, len, partial_payload)
      :incomplete -> :more
      {:error, _} = error -> error
    end
  end

  def handle_partial(%{translate?: true}, tag, len, _partial_payload) when tag in [?C, ?D] do
    with :ok <- PreparedStatements.check_close_or_describe_len(len), do: :buffer
  end

  def handle_partial(state, ?P, len, _partial_payload) do
    cond do
      not state.translate? and state.leak_action == :ignore ->
        :stream

      len > @max_buffered_parse_size ->
        {:error, %MessageTooLargeError{what: "Parse message", limit: @max_buffered_parse_size}}

      true ->
        :buffer
    end
  end

  def handle_partial(state, ?Q, len, _partial_payload) do
    # Without the length and the null terminator.
    query_size = len - 5

    cond do
      state.leak_action == :ignore and not state.check_simple_query_prepare? ->
        :stream

      MessageHandlerHelpers.too_large?(query_size) ->
        MessageHandlerHelpers.warn_too_large(query_size)
        :stream

      true ->
        :buffer
    end
  end

  def handle_partial(_state, _tag, _len, _partial_payload), do: :stream

  defp stream_bind(state, len, partial_payload) do
    case PreparedStatements.handle_bind_message(state.prepared_statements, len, partial_payload) do
      {:ok, new_ps_state, pkt} when is_tuple(pkt) ->
        {:stream, record(%{state | prepared_statements: new_ps_state}, {:ps, ?B}), pkt}

      # The unnamed statement needs no translation.
      {:ok, _ps_state, _pkt} ->
        :stream

      error ->
        error
    end
  end

  # Recorded in the write that completes the message.
  @impl true
  def handle_streamed(state, tag), do: record(state, tag)

  @impl true
  def handle_message(%{translate?: true} = state, tag, len, payload)
      when tag in [?P, ?B, ?C, ?D] do
    with :ok <- PreparedStatements.validate_message(tag, payload),
         do: do_handle_message(state, tag, len, payload)
  end

  def handle_message(state, tag, len, payload), do: do_handle_message(state, tag, len, payload)

  defp do_handle_message(state, tag, len, payload) do
    case {tag, state.translate?} do
      {?P, _translate?} ->
        ParseMessageHandler.handle_message(state, len, payload)

      {?Q, _translate?} ->
        SimpleQueryHandler.handle_message(state, len, payload)

      {?B, true} ->
        PreparedStatements.handle_bind_message(state.prepared_statements, len, payload)

      {?C, true} ->
        PreparedStatements.handle_close_message(state.prepared_statements, len, payload)

      {?D, true} ->
        PreparedStatements.handle_describe_message(state.prepared_statements, len, payload)

      {_tag, _translate?} ->
        {:ok, state.prepared_statements, <<tag, len::32, payload::binary>>}
    end
    |> case do
      {:ok, new_ps_state, pkt} when is_tuple(pkt) ->
        {:ok, record(%{state | prepared_statements: new_ps_state}, {:ps, tag}), pkt}

      {:ok, new_ps_state, pkt} ->
        {:ok, record(%{state | prepared_statements: new_ps_state}, tag), pkt}

      error ->
        error
    end
  end

  defp record(state, tag), do: %{state | forwarded: [tag | state.forwarded]}
end
