defmodule Supavisor.Errors.MalformedMessageError do
  @moduledoc """
  This error is returned when a client message doesn't follow the protocol.
  """

  use Supavisor.Error, [:tag, code: "EMALFORMEDMSG"]

  @type t() :: %__MODULE__{tag: byte(), code: binary()}

  @impl Supavisor.Error
  def error_message(%{tag: tag}), do: "malformed message of type #{inspect(<<tag>>)}"

  @impl Supavisor.Error
  def postgres_error(error),
    do: Supavisor.Error.protocol_error("FATAL", "08P01", message(error))

  @impl Supavisor.Error
  def fault(_), do: :user
end
