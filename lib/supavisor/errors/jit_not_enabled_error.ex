defmodule Supavisor.Errors.JitNotEnabledError do
  @moduledoc """
  This error is returned when a client requests JIT authentication but the tenant
  does not have JIT enabled
  """

  use Supavisor.Error, [:user, code: "EJITNOTENABLED"]

  @type t() :: %__MODULE__{
          user: binary() | nil,
          code: binary()
        }

  @impl Supavisor.Error
  def error_message(%{user: user}) do
    "JIT authentication is not enabled for user: #{user}"
  end

  @impl Supavisor.Error
  def postgres_error(error) do
    Supavisor.Error.protocol_error("FATAL", "28000", message(error))
  end

  @impl Supavisor.Error
  def response_delay(_), do: Supavisor.Error.short_response_delay()

  @impl Supavisor.Error
  def fault(_), do: :user
end
