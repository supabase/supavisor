defmodule Supavisor.Protocol.MessageHandler do
  @moduledoc """
  Behaviour for handling PostgreSQL protocol messages in a streaming context.

  Message handlers can specify which message types they're interested in and
  implement the logic for processing those messages.
  """

  @doc """
  Returns a list of message tags (bytes) that this handler processes.

  Only messages with these tags will be passed to handle_message/4, or to handle_partial/4
  when they arrive incomplete.
  """
  @callback handled_message_types() :: [byte()]

  @doc """
  Initializes the handler's state.
  """
  @callback init_state() :: any()

  @doc """
  Called when a message of an interested type arrives incomplete, with the part of its payload
  that is already here.

  - `:buffer` buffers the message until complete and then passes it to `handle_message/4`.
  - `:more` buffers what is here until the next read, and then decides again. What is
    buffered is copied and looked at again on every read, so the handler must bound how much
    it buffers.
  - `:stream` forwards the message as it arrives, and calls `handle_streamed/2` once its last
    byte has been forwarded.
  - `{:stream, new_handler_state, output_packet}` forwards `output_packet` in place of the part
    that is here, and the rest of the message as it arrives. The message counts as handled, so
    `handle_streamed/2` isn't called for it.
  - `{:error, exception}` rejects the message, before any more of it is buffered.
  """
  @callback handle_partial(
              handler_state :: any(),
              tag :: byte(),
              len :: non_neg_integer(),
              partial_payload :: binary()
            ) ::
              :buffer
              | :more
              | :stream
              | {:stream, new_handler_state :: any(), output_packet :: iodata() | tuple()}
              | {:error, Exception.t()}

  @doc """
  Called once the last byte of a message `handle_partial/4` returned `:stream` for has been
  forwarded.
  """
  @callback handle_streamed(handler_state :: any(), tag :: byte()) :: new_handler_state :: any()

  @doc """
  Handles a message that matches one of the interested message types.
  """
  @callback handle_message(
              handler_state :: any(),
              tag :: byte(),
              len :: non_neg_integer(),
              payload :: binary()
            ) ::
              {:ok, new_handler_state :: any(), output_packet :: iodata() | tuple()}
              | {:error, Exception.t()}
end
