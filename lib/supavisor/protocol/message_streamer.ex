defmodule Supavisor.Protocol.MessageStreamer do
  @moduledoc """
  Handles streaming PostgreSQL protocol messages and delegates to a message handler.

  This module handles the low-level packet parsing, buffering, and streaming logic,
  while delegating actual message processing to a handler that implements the
  MessageHandler behaviour.
  """

  alias Supavisor.Errors.MalformedMessageError

  require Record

  Record.defrecord(
    :stream_state,
    handler_module: nil,
    handler_state: nil,
    pending_bin: <<>>,
    pending_msg: nil,
    pkts: [],
    in_flight_pkt: nil,
    handle_streamed?: false
  )

  @type stream_state() ::
          record(:stream_state,
            handler_module: module(),
            handler_state: any(),
            pending_bin: binary(),
            pending_msg: {remaining_len :: pos_integer(), iodata()} | nil,
            pkts: [binary() | tuple()],
            in_flight_pkt: {tag :: binary(), remaining_len :: non_neg_integer()} | nil,
            # Whether handle_partial/4 returned :stream for the message in flight, so
            # handle_streamed/2 is due when it completes.
            handle_streamed?: boolean()
          )

  @type pkt() :: binary()

  @doc """
  Creates a new stream state with the given handler module.
  """
  @spec new_stream_state(module()) :: stream_state()
  def new_stream_state(handler_module) do
    stream_state(
      handler_module: handler_module,
      handler_state: handler_module.init_state(),
      pending_bin: <<>>,
      pending_msg: nil,
      pkts: [],
      in_flight_pkt: nil,
      handle_streamed?: false
    )
  end

  @doc """
  Handles incoming packet data and returns processed packets.

  Errors are dependent on the message handler implementation, except for
  `Supavisor.Errors.MalformedMessageError`
  """
  @spec handle_packets(stream_state(), pkt()) ::
          {:ok, stream_state(), [pkt() | tuple()]}
          | {:error, Exception.t()}
  def handle_packets(acc, binary) do
    case do_handle_packets(acc, binary) do
      {:ok, acc} ->
        {:ok, stream_state(acc, pkts: []), Enum.reverse(stream_state(acc, :pkts))}

      error ->
        error
    end
  end

  defp do_handle_packets(acc, binary) do
    case acc do
      stream_state(in_flight_pkt: {_tag, _len}) ->
        handle_in_flight(acc, binary)

      stream_state(pending_msg: {_remaining_len, _chunks}) ->
        handle_pending_msg(acc, binary)

      stream_state(pending_bin: "") ->
        handle_pkt(acc, binary)

      stream_state(pending_bin: pending_bin) ->
        handle_pkt(stream_state(acc, pending_bin: ""), pending_bin <> binary)
    end
  end

  defp handle_in_flight(acc, binary) do
    {tag, remaining_len} = stream_state(acc, :in_flight_pkt)

    case binary do
      # Message is complete
      <<rest_of_message::binary-size(^remaining_len), rest::binary>> ->
        handler_state = stream_state(acc, :handler_state)

        handler_state =
          if stream_state(acc, :handle_streamed?),
            do: stream_state(acc, :handler_module).handle_streamed(handler_state, tag),
            else: handler_state

        new_stream_state =
          stream_state(acc,
            pkts: [rest_of_message | stream_state(acc, :pkts)],
            handler_state: handler_state,
            in_flight_pkt: nil,
            handle_streamed?: false
          )

        do_handle_packets(new_stream_state, rest)

      # Message is incomplete, continue in flight
      rest_of_message ->
        new_stream_state =
          stream_state(acc,
            pkts: [rest_of_message | stream_state(acc, :pkts)],
            in_flight_pkt: {tag, remaining_len - byte_size(rest_of_message)}
          )

        {:ok, new_stream_state}
    end
  end

  # Chunks of a handled message are kept as iodata and joined once the message is
  # complete, so each read costs its own size rather than the size buffered so far.
  defp handle_pending_msg(acc, binary) do
    {remaining_len, chunks} = stream_state(acc, :pending_msg)

    case binary do
      <<last_chunk::binary-size(^remaining_len), rest::binary>> ->
        msg = IO.iodata_to_binary([chunks, last_chunk])

        with {:ok, acc} <- handle_pkt(stream_state(acc, pending_msg: nil), msg) do
          do_handle_packets(acc, rest)
        end

      chunk ->
        {:ok,
         stream_state(acc,
           pending_msg: {remaining_len - byte_size(chunk), [chunks, chunk]}
         )}
    end
  end

  defp handle_pkt(acc, binary) do
    case binary do
      <<tag, len::32, payload::binary-size(len - 4), rest::binary>> ->
        case handle_message(acc, binary, tag, len, payload) do
          {:ok, new_handler_state, pkt} ->
            do_handle_packets(
              stream_state(acc,
                pkts: [pkt | stream_state(acc, :pkts)],
                handler_state: new_handler_state
              ),
              rest
            )

          err ->
            err
        end

      # The length includes itself, so a message with one under 4 would never complete. It's a
      # signed Int32 in the protocol, and a handler that rewrites a message of a larger length
      # could wrap it.
      <<tag, len::32, _rest::binary>> when len < 4 or len > 0x7FFFFFFF ->
        {:error, %MalformedMessageError{tag: tag}}

      # Incomplete message with known len
      <<tag, len::32, partial_payload::binary>> = bin ->
        handler_module = stream_state(acc, :handler_module)
        handler_state = stream_state(acc, :handler_state)
        handled? = tag in handler_module.handled_message_types()

        partial =
          if handled?,
            do: handler_module.handle_partial(handler_state, tag, len, partial_payload),
            else: :stream

        remaining_len = len + 1 - byte_size(bin)

        case partial do
          :buffer ->
            {:ok, stream_state(acc, pending_msg: {remaining_len, bin})}

          # Small, so copied rather than keeping the whole read it is part of alive.
          :more ->
            {:ok, stream_state(acc, pending_bin: :binary.copy(bin))}

          :stream ->
            {:ok, stream_in_flight(acc, tag, remaining_len, bin, handler_state, handled?)}

          {:stream, new_handler_state, pkt} ->
            {:ok, stream_in_flight(acc, tag, remaining_len, pkt, new_handler_state, false)}

          {:error, _reason} = error ->
            error
        end

      # Incomplete message
      bin ->
        {:ok, stream_state(acc, pending_bin: bin)}
    end
  end

  defp stream_in_flight(acc, tag, remaining_len, pkt, handler_state, handle_streamed?) do
    stream_state(acc,
      pkts: [pkt | stream_state(acc, :pkts)],
      handler_state: handler_state,
      in_flight_pkt: {tag, remaining_len},
      handle_streamed?: handle_streamed?
    )
  end

  # `binary` starts with the message.
  defp handle_message(acc, binary, tag, len, payload) do
    handler_module = stream_state(acc, :handler_module)
    handler_state = stream_state(acc, :handler_state)
    handled_message_types = handler_module.handled_message_types()

    if tag in handled_message_types do
      handler_module.handle_message(handler_state, tag, len, payload)
    else
      # Passed through as a slice of the read, so its payload isn't copied.
      {:ok, handler_state, binary_part(binary, 0, len + 1)}
    end
  end

  def update_state(acc, fun) do
    new_handler_state = fun.(stream_state(acc, :handler_state))
    stream_state(acc, handler_state: new_handler_state)
  end
end
