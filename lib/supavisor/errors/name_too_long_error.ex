defmodule Supavisor.Errors.NameTooLongError do
  @moduledoc """
  This error is returned when a portal or prepared statement name in a client message is too
  long.
  """

  use Supavisor.Error, [:limit, code: "ENAMETOOLONG"]

  @type t() :: %__MODULE__{limit: pos_integer(), code: binary()}

  @impl Supavisor.Error
  def error_message(%{limit: limit}),
    do: "portal or prepared statement name is over #{limit} bytes"

  @impl Supavisor.Error
  def postgres_error(error),
    do: Supavisor.Error.protocol_error("FATAL", "42622", message(error))

  @impl Supavisor.Error
  def fault(_), do: :user
end
