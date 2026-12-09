defmodule Supavisor.Errors.AuthQueryErrorTest do
  use ExUnit.Case, async: true

  alias Supavisor.Errors.AuthQueryError

  @user_reasons [
    :no_auth_query,
    :user_not_found,
    :wrong_format,
    :unsupported_secret_format,
    :parse_error,
    :md5_not_supported,
    :too_many_iterations,
    :too_few_iterations
  ]

  for reason <- @user_reasons do
    test "#{reason} is user fault" do
      assert AuthQueryError.fault(%AuthQueryError{reason: unquote(reason)}) == :user
    end
  end

  test "query_failed with a Postgres error is user fault" do
    error = %AuthQueryError{reason: :query_failed, details: %Postgrex.Error{postgres: %{}}}
    assert AuthQueryError.fault(error) == :user
  end

  test "query_failed from connection trouble is database fault" do
    details = %DBConnection.ConnectionError{message: "x", reason: :queue_timeout}
    error = %AuthQueryError{reason: :query_failed, details: details}
    assert AuthQueryError.fault(error) == :database
  end

  test "connection_failed is database fault" do
    assert AuthQueryError.fault(%AuthQueryError{reason: :connection_failed}) == :database
  end

  test "secret checker timeout is supavisor fault" do
    assert AuthQueryError.fault(%AuthQueryError{reason: :timeout}) == :supavisor
  end
end
