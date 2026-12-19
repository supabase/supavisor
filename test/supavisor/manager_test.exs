defmodule Supavisor.ManagerTest do
  use Supavisor.DataCase, async: false

  require Supavisor

  import Supavisor.TenantsFixtures
  import Supavisor.Asserts, only: [assert_eventually: 1]

  alias Supavisor.Manager

  @tenant "manager_test_tenant"
  @secret %Supavisor.Secrets.PasswordSecrets{user: "postgres", password: "postgres"}

  setup do
    tenant_fixture(%{external_id: @tenant})

    id =
      Supavisor.id(
        type: :single,
        tenant: @tenant,
        user: "postgres",
        mode: :transaction,
        db: "supavisor_test",
        search_path: nil
      )

    {:ok, sup} = Supavisor.start(id, @secret)
    on_exit(fn -> Supavisor.stop(id) end)

    %{id: id, sup: sup, manager: Supavisor.get_local_manager(id)}
  end

  describe "subscriber check" do
    test "unsubscribe restarts the check timer", %{manager: manager} do
      %{check_ref: old_ref} = :sys.get_state(manager)

      {:ok, _, _} = Manager.subscribe(manager, self())
      :ok = Manager.unsubscribe(manager)

      %{check_ref: new_ref} = :sys.get_state(manager)

      assert new_ref != old_ref
      refute Process.read_timer(old_ref)
      assert is_integer(Process.read_timer(new_ref))
    end

    test "stops the pool when the check finds no subscribers", %{sup: sup, manager: manager} do
      {:ok, _, _} = Manager.subscribe(manager, self())
      :ok = Manager.unsubscribe(manager)

      send(manager, :check_subscribers)

      assert_eventually(fn -> not Process.alive?(sup) end)
    end
  end
end
