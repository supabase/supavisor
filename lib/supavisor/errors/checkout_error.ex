defmodule Supavisor.Errors.CheckoutError do
  @moduledoc """
  Returned when checking out a DbHandler fails, includes a postgres error explaining the reason

  `relayed` is true when the error came from the pool node, which already recorded it.
  """

  use Supavisor.Error, [:pid, :postgres_error, relayed: false, code: "ECHECKOUTFAILED"]

  @type t() :: %__MODULE__{
          pid: pid(),
          postgres_error: map(),
          relayed: boolean(),
          code: binary()
        }

  @impl Supavisor.Error
  def error_message(%{postgres_error: postgres_error}) do
    "checkout failed due to #{inspect(postgres_error)}"
  end

  @impl Supavisor.Error
  def postgres_error(%{postgres_error: postgres_error}) do
    postgres_error
  end
end
