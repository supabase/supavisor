defmodule Supavisor.Errors.MessageTooLargeError do
  @moduledoc """
  This error is returned when a client message, or a name in it, is too large to be buffered.
  """

  use Supavisor.Error, [:what, :limit, code: "EMSGTOOLARGE"]

  @type t() :: %__MODULE__{what: String.t(), limit: pos_integer(), code: binary()}

  @impl Supavisor.Error
  def error_message(%{what: what, limit: limit}), do: "#{what} is over #{limit} bytes"

  @impl Supavisor.Error
  def postgres_error(error),
    do: Supavisor.Error.protocol_error("FATAL", "54000", message(error))

  @impl Supavisor.Error
  def fault(_), do: :user
end
