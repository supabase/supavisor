defmodule Supavisor.ClientAuthenticationTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Supavisor.Support.ClientAuthenticationHelpers

  alias Supavisor.ClientAuthentication

  describe "invalidate_local/2" do
    test "returns :ok and logs a warning when the cache is not running" do
      on_exit(fn -> Supervisor.restart_child(Supavisor.Supervisor, Cachex) end)

      assert Process.whereis(Supavisor.Cache) != nil
      :ok = Supervisor.terminate_child(Supavisor.Supervisor, Cachex)
      refute Process.whereis(Supavisor.Cache)

      log =
        capture_log(fn ->
          assert :ok = ClientAuthentication.invalidate_local("some_tenant", "some_user")
        end)

      assert log =~ "[warning]"
      assert log =~ "Client authentication cache not available"
      assert log =~ "some_tenant/some_user"
      assert log =~ ":no_cache"
    end

    test "returns :ok without warning when the cache has no entry for the tenant/user" do
      log =
        capture_log(fn ->
          assert :ok =
                   ClientAuthentication.invalidate_local("nonexistent_tenant", "nonexistent_user")
        end)

      refute log =~ "cache not available"
    end

    test "returns :ok without warning when the cache is running" do
      seed_cache("tenant", "user")

      log =
        capture_log(fn ->
          assert :ok = ClientAuthentication.invalidate_local("tenant", "user")
        end)

      refute log =~ "cache not available"
    end
  end

  describe "invalidate_global/4" do
    test "logs an error on RPC failure" do
      seed_cache("tenant", "user")

      assert capture_log(fn ->
               :ok =
                 ClientAuthentication.invalidate_global("some_id", "some_user", :infinity, [
                   node(),
                   :nonexistent
                 ])
             end) =~ ~r/Client authentication invalidation failure.*(nonexistent)/
    end
  end
end
