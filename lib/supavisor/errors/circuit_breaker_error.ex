defmodule Supavisor.Errors.CircuitBreakerError do
  @moduledoc """
  This error is returned when the circuit breaker is open for a particular operation
  """

  use Supavisor.Error, [:operation, :blocked_until, :fault, code: "ECIRCUITBREAKER"]

  @type t() :: %__MODULE__{
          operation: atom(),
          blocked_until: term(),
          fault: Supavisor.Error.fault() | nil,
          code: binary()
        }

  @impl Supavisor.Error
  def error_message(%{operation: operation}) do
    Supavisor.CircuitBreaker.explanation(operation)
  end

  @impl Supavisor.Error
  def log_message(%{operation: operation, blocked_until: blocked_until}) do
    explanation = Supavisor.CircuitBreaker.explanation(operation)

    "circuit breaker open for operation: #{operation}, blocked until: #{blocked_until}, #{explanation}"
  end

  @impl Supavisor.Error
  def response_delay(_), do: Supavisor.Error.long_response_delay()

  # auth_error is tripped by the client's own failures; the others report the
  # fault of the failure that opened the circuit.
  @impl Supavisor.Error
  def fault(%{operation: :auth_error}), do: :user
  def fault(%{fault: fault}) when not is_nil(fault), do: fault
  def fault(_), do: :supavisor
end
