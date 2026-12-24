defmodule Supavisor.Errors.MessageTooLargeError do
  @moduledoc """
  This error is returned when a client message is over the length allowed for its type.
  """

  use Supavisor.Error, [:tag, :limit, code: "EMSGTOOLARGE"]

  @type t() :: %__MODULE__{tag: byte(), limit: pos_integer(), code: binary()}

  @impl Supavisor.Error
  def error_message(%{tag: tag, limit: limit}),
    do: "message of type #{inspect(<<tag>>)} is over #{limit} bytes"

  @impl Supavisor.Error
  def postgres_error(error),
    do: Supavisor.Error.protocol_error("FATAL", "54000", message(error))

  @impl Supavisor.Error
  def fault(_), do: :user
end
