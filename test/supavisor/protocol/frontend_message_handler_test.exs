defmodule Supavisor.Protocol.FrontendMessageHandlerTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog
  import Supavisor.Asserts

  alias Supavisor.Protocol.FrontendMessageHandler
  alias Supavisor.Protocol.MessageStreamer

  require MessageStreamer

  setup do
    stream_state = MessageStreamer.new_stream_state(FrontendMessageHandler)

    {:ok, stream_state: stream_state}
  end

  describe "MessageStreamer integration" do
    test "unnamed prepared statements are passed through unchanged", %{
      stream_state: stream_state
    } do
      original_bin = <<?P, 16::32, 0, "select 1", 0, 0, 0>>

      {:ok, new_stream_state, result} =
        MessageStreamer.handle_packets(stream_state, original_bin)

      # Should return unchanged
      assert MessageStreamer.stream_state(new_stream_state, :handler_state).prepared_statements ==
               MessageStreamer.stream_state(stream_state, :handler_state).prepared_statements

      assert result == [original_bin]
    end

    test "passthrough for message types we ignore", %{
      stream_state: stream_state
    } do
      # Flush message (should pass through)
      original_bin = <<?H, 4::32>>

      {:ok, new_stream_state, result} =
        MessageStreamer.handle_packets(stream_state, original_bin)

      # Should return unchanged
      assert MessageStreamer.stream_state(new_stream_state, :handler_state) ==
               MessageStreamer.stream_state(stream_state, :handler_state)

      assert result == [original_bin]
    end

    test "simple query with prepared statement commands returns error" do
      stream_state =
        MessageStreamer.new_stream_state(FrontendMessageHandler)
        |> with_simple_query_prepare_check()

      prepare_bin = <<?Q, 27::32, "PREPARE stmt AS SELECT 1">>

      assert {:error, %Supavisor.Errors.SimpleQueryNotSupportedError{}} =
               error = MessageStreamer.handle_packets(stream_state, prepare_bin)

      assert_valid_error(error)

      execute_bin = <<?Q, 19::32, "EXECUTE stmt(1)">>

      assert {:error, %Supavisor.Errors.SimpleQueryNotSupportedError{}} =
               error = MessageStreamer.handle_packets(stream_state, execute_bin)

      assert_valid_error(error)

      deallocate_bin = <<?Q, 19::32, "DEALLOCATE stmt">>

      assert {:error, %Supavisor.Errors.SimpleQueryNotSupportedError{}} =
               error = MessageStreamer.handle_packets(stream_state, deallocate_bin)

      assert_valid_error(error)
    end

    test "regular simple query passes through unchanged", %{stream_state: stream_state} do
      original_bin = <<?Q, 12::32, "SELECT 1">>

      {:ok, new_stream_state, result} =
        MessageStreamer.handle_packets(stream_state, original_bin)

      assert MessageStreamer.stream_state(new_stream_state, :handler_state).prepared_statements ==
               MessageStreamer.stream_state(stream_state, :handler_state).prepared_statements

      assert result == [original_bin]
    end

    test "multiple statements with prepared statement commands returns error" do
      stream_state =
        MessageStreamer.new_stream_state(FrontendMessageHandler)
        |> with_simple_query_prepare_check()

      multi_query_bin = <<?Q, 36::32, "SELECT 1; PREPARE stmt AS SELECT 2">>

      assert {:error, %Supavisor.Errors.SimpleQueryNotSupportedError{}} =
               error = MessageStreamer.handle_packets(stream_state, multi_query_bin)

      assert_valid_error(error)
    end

    test "prepared statement commands pass through when the check is disabled", %{
      stream_state: stream_state
    } do
      prepare_bin = simple_query("PREPARE stmt AS SELECT 1")

      assert {:ok, _, [^prepare_bin]} =
               MessageStreamer.handle_packets(stream_state, prepare_bin)
    end

    test "multiple allowed statements pass through unchanged", %{stream_state: stream_state} do
      multi_query_bin = <<?Q, 32::32, "SELECT 1; SELECT 2; SELECT 3">>

      {:ok, new_stream_state, result} =
        MessageStreamer.handle_packets(stream_state, multi_query_bin)

      assert MessageStreamer.stream_state(new_stream_state, :handler_state).prepared_statements ==
               MessageStreamer.stream_state(stream_state, :handler_state).prepared_statements

      assert result == [multi_query_bin]
    end
  end

  defp with_leak_action(stream_state, action) do
    MessageStreamer.update_state(stream_state, &%{&1 | leak_action: action})
  end

  defp with_simple_query_prepare_check(stream_state) do
    MessageStreamer.update_state(stream_state, &%{&1 | check_simple_query_prepare?: true})
  end

  defp message(tag, payload), do: <<tag, byte_size(payload) + 4::32, payload::binary>>

  defp simple_query(query), do: message(?Q, <<query::binary, 0>>)

  defp parse_message(query), do: message(?P, <<0, query::binary, 0, 0::16>>)

  defp padded_query(query, size) do
    query <> String.duplicate("x", size - byte_size(query))
  end

  describe "SET statements in transaction mode" do
    test "ignore action passes SET through silently", %{stream_state: stream_state} do
      bin = simple_query("SET statement_timeout = '1s'")

      log =
        capture_log(fn ->
          assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
        end)

      refute log =~ "SET statement"
    end

    test "log action logs a warning and passes SET through", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :log)
      bin = simple_query("SET statement_timeout = '1s'")

      log =
        capture_log(fn ->
          assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
        end)

      assert log =~ "received session-level SET statement in transaction mode"
      refute log =~ "statement_timeout"
    end

    test "log action detects SET in Parse messages", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :log)
      bin = parse_message("SET statement_timeout = '1s'")

      log =
        capture_log(fn ->
          assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
        end)

      assert log =~ "received session-level SET statement in transaction mode"
      refute log =~ "statement_timeout"
    end

    test "log action ignores transaction-scoped SET variants", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :log)

      for query <- [
            "SET LOCAL statement_timeout = '1s'",
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SELECT 1"
          ] do
        bin = simple_query(query)

        log =
          capture_log(fn ->
            assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
          end)

        refute log =~ "SET statement"
      end
    end

    test "error action returns an error on simple query", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("SET statement_timeout = '1s'")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end

    test "error action returns an error on Parse message", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      bin = parse_message("SET statement_timeout = '1s'")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end

    test "error action detects SET in multi-statement simple queries", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("SELECT 1; SET statement_timeout = '1s'")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end

    test "error action passes transaction-scoped SET variants through", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SET LOCAL statement_timeout = '1s'",
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "BEGIN; SET LOCAL statement_timeout = '1s'; COMMIT"
          ] do
        bin = simple_query(query)
        assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "error action applies when translation is disabled", %{stream_state: stream_state} do
      stream_state =
        MessageStreamer.update_state(
          stream_state,
          &%{&1 | translate?: false, leak_action: :error}
        )

      bin = simple_query("SET statement_timeout = '1s'")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end
  end

  # Statements other than a bare SET that also outlive the transaction and so
  # leak state onto a backend the client will not get back.
  describe "other session-poisoning statements" do
    test "set_config with is_local=false is an equivalent of SET", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SELECT set_config('statement_timeout', '0', false)",
            "SELECT set_config('search_path', 'public', FALSE)",
            "SELECT pg_catalog.set_config('statement_timeout', '0', false)"
          ] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :set_config}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "set_config with is_local=true is transaction-scoped and allowed", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SELECT set_config('statement_timeout', '0', true)",
            "SELECT set_config('statement_timeout', '0', TRUE)"
          ] do
        bin = simple_query(query)
        assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "set_config with a non-literal is_local is allowed", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SELECT set_config('statement_timeout', '0', $1)",
            "SELECT set_config($1, $2, $3)"
          ] do
        bin = simple_query(query)
        assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "DISCARD wipes backend state, including our prepared statement cache", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- ["DISCARD ALL", "DISCARD PLANS", "DISCARD SEQUENCES", "DISCARD TEMP"] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :discard}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "session-scoped advisory locks are held on a backend the client loses", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SELECT pg_advisory_lock(1)",
            "SELECT pg_advisory_lock_shared(1)",
            "SELECT pg_try_advisory_lock(1)",
            "SELECT pg_advisory_unlock_all()"
          ] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :advisory_lock}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "xact-scoped advisory locks are released on commit and allowed", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "SELECT pg_advisory_xact_lock(1)",
            "SELECT pg_try_advisory_xact_lock(1)"
          ] do
        bin = simple_query(query)
        assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "LISTEN/UNLISTEN register notifications the client will never receive", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- ["LISTEN chan", "UNLISTEN chan", "UNLISTEN *"] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :listen}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "WITH HOLD cursors survive commit and stay open on the backend", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("DECLARE c CURSOR WITH HOLD FOR SELECT 1")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :hold_cursor}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end

    test "temp tables live for the lifetime of the backend connection", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)

      for query <- [
            "CREATE TEMP TABLE t (a int)",
            "CREATE TEMPORARY TABLE t (a int)",
            "CREATE TEMP TABLE t ON COMMIT PRESERVE ROWS AS SELECT 1"
          ] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :temp_table}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "ON COMMIT DROP temp tables do not outlive the transaction", %{
      stream_state: stream_state
    } do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("CREATE TEMP TABLE t ON COMMIT DROP AS SELECT 1")

      assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
    end

    test "SET CONSTRAINTS does not outlive the transaction", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("SET CONSTRAINTS ALL DEFERRED")

      assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
    end

    test "LOAD attaches a module to the session", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      bin = simple_query("LOAD 'auto_explain'")

      assert {:error, %Supavisor.Errors.SessionLeakError{leak: :load}} =
               error = MessageStreamer.handle_packets(stream_state, bin)

      assert_valid_error(error)
    end

    test "detected on the Parse path too, not just simple query", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)

      for {query, leak} <- [
            {"SELECT set_config('statement_timeout', '0', false)", :set_config},
            {"DISCARD ALL", :discard},
            {"SELECT pg_advisory_lock(1)", :advisory_lock},
            {"LISTEN chan", :listen}
          ] do
        bin = parse_message(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: ^leak}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "detected when buried in a multi-statement simple query", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)

      for {query, leak} <- [
            {"SELECT 1; SELECT set_config('statement_timeout', '0', false)", :set_config},
            {"SELECT 1; DISCARD ALL", :discard},
            {"SELECT 1; LISTEN chan", :listen}
          ] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: ^leak}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "reports the first leak when a query has several", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)

      for {query, leak} <- [
            {"DISCARD ALL; LISTEN chan", :discard},
            {"LISTEN chan; DISCARD ALL", :listen},
            {"SELECT 1; LOAD 'auto_explain'; DISCARD ALL", :load}
          ] do
        bin = simple_query(query)

        assert {:error, %Supavisor.Errors.SessionLeakError{leak: ^leak}} =
                 error = MessageStreamer.handle_packets(stream_state, bin)

        assert_valid_error(error)
      end
    end

    test "log action warns instead of erroring", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :log)
      bin = simple_query("DISCARD ALL")

      log =
        capture_log(fn ->
          assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
        end)

      assert log =~ "received DISCARD statement in transaction mode"
    end

    test "non-UTF-8 queries are passed through unchecked, with a warning", %{
      stream_state: stream_state
    } do
      stream_state =
        stream_state
        |> with_leak_action(:error)
        |> with_simple_query_prepare_check()

      # 'café' in LATIN1
      for query <- [
            <<"SET application_name = 'caf", 0xE9, "'">>,
            <<"PREPARE p AS SELECT 'caf", 0xE9, "'">>
          ],
          bin <- [simple_query(query), parse_message(query)] do
        log =
          capture_log(fn ->
            assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
          end)

        assert log =~
                 "skipped transaction mode checks for query that is not valid UTF-8, " <>
                   "client_encoding other than UTF8 is not supported"
      end
    end

    test "queries up to 1 KB are checked", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      query = padded_query("SET statement_timeout = '1s'; --", 1024)

      for bin <- [simple_query(query), parse_message(query)] do
        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
                 MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "queries over 1 KB are passed through unchecked, with a warning", %{
      stream_state: stream_state
    } do
      stream_state =
        stream_state
        |> with_leak_action(:error)
        |> with_simple_query_prepare_check()

      for query <- [
            padded_query("SET statement_timeout = '1s'; --", 1025),
            padded_query("PREPARE p AS SELECT 1; --", 1025)
          ],
          bin <- [simple_query(query), parse_message(query)] do
        log =
          capture_log(fn ->
            assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
          end)

        assert log =~
                 "skipped transaction mode checks for query of 1025 bytes, larger than the 1024 byte limit"
      end
    end

    test "queries with long runs of operator characters are passed through unchecked, with a warning",
         %{stream_state: stream_state} do
      stream_state =
        stream_state
        |> with_leak_action(:error)
        |> with_simple_query_prepare_check()

      operators = String.duplicate("+", 300)

      for query <- [
            "SET statement_timeout = '1s'; SELECT #{operators}1",
            "PREPARE p AS SELECT #{operators}1"
          ],
          bin <- [simple_query(query), parse_message(query)] do
        log =
          capture_log(fn ->
            assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
          end)

        assert log =~
                 "skipped transaction mode checks for query with long runs of operator characters"
      end
    end

    test "comment banners are still checked", %{stream_state: stream_state} do
      stream_state = with_leak_action(stream_state, :error)
      query = "/*" <> String.duplicate("*", 200) <> "*/ SET statement_timeout = '1s'"

      for bin <- [simple_query(query), parse_message(query)] do
        assert {:error, %Supavisor.Errors.SessionLeakError{leak: :session_set}} =
                 MessageStreamer.handle_packets(stream_state, bin)
      end
    end

    test "ignore action passes them through silently", %{stream_state: stream_state} do
      for query <- [
            "SELECT set_config('statement_timeout', '0', false)",
            "DISCARD ALL",
            "SELECT pg_advisory_lock(1)",
            "LISTEN chan"
          ] do
        bin = simple_query(query)

        log =
          capture_log(fn ->
            assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(stream_state, bin)
          end)

        refute log =~ "transaction mode"
      end
    end
  end

  # Frames `bin` and returns the messages recorded as forwarded.
  defp forwarded(stream_state, bin) do
    {:ok, new_stream_state, _result} = MessageStreamer.handle_packets(stream_state, bin)
    hs = MessageStreamer.stream_state(new_stream_state, :handler_state)
    {forwarded, _hs} = FrontendMessageHandler.take_forwarded(hs)
    forwarded
  end

  describe "forwarded message recording" do
    test "records every message that affects the backend, in order", %{
      stream_state: stream_state
    } do
      bin =
        <<?Q, 12::32, "SELECT 1">> <>
          <<?P, 16::32, 0, "select 1", 0, 0, 0>> <>
          <<?B, 12::32, 0, 0, 0, 0, 0, 0, 0, 0>> <>
          <<?D, 6::32, ?P, 0>> <>
          <<?E, 9::32, 0, 0, 0, 0, 200>> <>
          <<?C, 6::32, ?P, 0>> <>
          <<?S, 4::32>> <>
          <<?F, 4::32>> <>
          <<?c, 4::32>> <>
          <<?f, 5::32, 0>>

      assert forwarded(stream_state, bin) == [?Q, ?P, ?B, ?D, ?E, ?C, ?S, ?F, ?c, ?f]
    end

    test "doesn't record CopyData or Flush", %{stream_state: stream_state} do
      bin = <<?d, 6::32, "1\n">> <> <<?H, 4::32>> <> <<?c, 4::32>>

      assert forwarded(stream_state, bin) == [?c]
    end

    test "records a translated prepared statement packet with its tag", %{
      stream_state: stream_state
    } do
      bin = <<?P, 18::32, "s1", 0, "select 1", 0, 0::16>> <> <<?S, 4::32>>

      assert forwarded(stream_state, bin) == [{:ps, ?P}, ?S]
    end

    test "records a message only once it is fully framed across writes", %{
      stream_state: stream_state
    } do
      <<first::binary-size(3), second::binary>> = <<?S, 4::32>>

      {:ok, stream_state, _} = MessageStreamer.handle_packets(stream_state, first)
      hs = MessageStreamer.stream_state(stream_state, :handler_state)
      assert {[], hs} = FrontendMessageHandler.take_forwarded(hs)

      stream_state = MessageStreamer.stream_state(stream_state, handler_state: hs)
      assert forwarded(stream_state, second) == [?S]
    end

    test "take_forwarded clears what was recorded", %{stream_state: stream_state} do
      {:ok, stream_state, _} = MessageStreamer.handle_packets(stream_state, <<?S, 4::32>>)
      hs = MessageStreamer.stream_state(stream_state, :handler_state)

      assert {[?S], hs} = FrontendMessageHandler.take_forwarded(hs)
      assert {[], _hs} = FrontendMessageHandler.take_forwarded(hs)
    end

    test "records messages verbatim when translation is disabled", %{
      stream_state: stream_state
    } do
      stream_state = MessageStreamer.update_state(stream_state, &%{&1 | translate?: false})
      bin = <<?P, 18::32, "s1", 0, "select 1", 0, 0::16>> <> <<?S, 4::32>>

      {:ok, new_stream_state, result} = MessageStreamer.handle_packets(stream_state, bin)
      hs = MessageStreamer.stream_state(new_stream_state, :handler_state)

      assert {[?P, ?S], _hs} = FrontendMessageHandler.take_forwarded(hs)
      assert IO.iodata_to_binary(result) == bin
    end
  end

  describe "split messages" do
    # Sends `bin` in two reads, split at `at`, and returns each read's output and the tags
    # recorded across both.
    defp split_send(stream_state, bin, at) do
      <<first::binary-size(^at), second::binary>> = bin
      {:ok, stream_state, first_out} = MessageStreamer.handle_packets(stream_state, first)
      {:ok, stream_state, second_out} = MessageStreamer.handle_packets(stream_state, second)
      hs = MessageStreamer.stream_state(stream_state, :handler_state)
      {forwarded, _hs} = FrontendMessageHandler.take_forwarded(hs)
      {first_out, second_out, forwarded}
    end

    defp all_off(stream_state) do
      MessageStreamer.update_state(stream_state, &%{&1 | translate?: false, leak_action: :ignore})
    end

    @bind <<?B, 24::32, 0, "s1", 0, 0::16, 1::16, 6::32, "abcdef", 0::16>>
    @named_parse <<?P, 18::32, "s1", 0, "select 1", 0, 0::16>>

    test "streams a message no enabled feature reads", %{stream_state: stream_state} do
      stream_state = all_off(stream_state)

      for bin <- [@bind, @named_parse, simple_query("SELECT 1"), <<?E, 9::32, 0, 0, 0, 0, 200>>] do
        {first, second, forwarded} = split_send(stream_state, bin, 8)
        <<tag, _::binary>> = bin

        assert first == [binary_part(bin, 0, 8)]
        assert IO.iodata_to_binary(second) == binary_part(bin, 8, byte_size(bin) - 8)
        assert forwarded == [tag]
      end
    end

    # A CopyFail ending a failed COPY syncs the backend on the write that records it, so that
    # has to be the write that completes it.
    test "records a streamed message in the write that completes it", %{
      stream_state: stream_state
    } do
      stream_state = all_off(stream_state)
      <<first::binary-size(8), second::binary>> = <<?f, 10::32, "boom!", 0>>

      {:ok, stream_state, [^first]} = MessageStreamer.handle_packets(stream_state, first)
      hs = MessageStreamer.stream_state(stream_state, :handler_state)
      assert {[], hs} = FrontendMessageHandler.take_forwarded(hs)

      stream_state = MessageStreamer.stream_state(stream_state, handler_state: hs)
      assert forwarded(stream_state, second) == [?f]
    end

    test "streams a named Bind once its names arrive, wherever it is split", %{
      stream_state: stream_state
    } do
      {:ok, stream_state, [{:parse_pkt, name, parse_pkt}]} =
        MessageStreamer.handle_packets(stream_state, @named_parse)

      {:ok, _, [{:bind_pkt, ^name, whole_bind, ^parse_pkt}]} =
        MessageStreamer.handle_packets(stream_state, @bind)

      # Tag, length, portal name and statement name.
      names_end = 5 + 1 + 3

      for at <- 1..(byte_size(@bind) - 1) do
        {first, second, forwarded} = split_send(stream_state, @bind, at)

        if at < names_end do
          assert first == []
          assert [{:bind_pkt, ^name, ^whole_bind, ^parse_pkt}] = second
        else
          assert [{:bind_pkt, ^name, bind_start, ^parse_pkt}] = first
          assert second == [binary_part(@bind, at, byte_size(@bind) - at)]
          assert bind_start <> hd(second) == whole_bind
        end

        assert forwarded == [{:ps, ?P}, {:ps, ?B}]

        # Recorded in the write that has the packet, since the DbHandler matches them.
        in_first = if first == [], do: [{:ps, ?P}], else: [{:ps, ?P}, {:ps, ?B}]
        assert forwarded(stream_state, binary_part(@bind, 0, at)) == in_first
      end
    end

    test "rejects a named Bind whose length would wrap once translated", %{
      stream_state: stream_state
    } do
      {:ok, stream_state, _} =
        MessageStreamer.handle_packets(
          stream_state,
          message(?P, <<"s1", 0, "select 1", 0, 0::16>>)
        )

      assert {:error, %Supavisor.Errors.MalformedMessageError{tag: ?B}} =
               MessageStreamer.handle_packets(
                 stream_state,
                 <<?B, 0xFFFFFFF0::32, 0, "s1", 0, 0::16>>
               )
    end

    test "streams an unnamed Bind verbatim", %{stream_state: stream_state} do
      bin = <<?B, 22::32, 0, 0, 0::16, 1::16, 6::32, "abcdef", 0::16>>

      assert {[], [^bin], [?B]} = split_send(stream_state, bin, 6)

      {first, second, forwarded} = split_send(stream_state, bin, 10)
      assert first == [binary_part(bin, 0, 10)]
      assert IO.iodata_to_binary([first, second]) == bin
      assert forwarded == [?B]
    end

    test "rejects a Bind for an unknown statement once its names arrive", %{
      stream_state: stream_state
    } do
      assert {:error, %Supavisor.Errors.PreparedStatementNotFoundError{name: "s1"}} =
               MessageStreamer.handle_packets(stream_state, binary_part(@bind, 0, 12))
    end

    # Sizes don't include the null terminator.
    test "rejects a name over 1024 bytes as soon as it arrives", %{stream_state: stream_state} do
      name = fn size -> <<String.duplicate("n", size)::binary, 0>> end
      parse = fn size -> message(?P, name.(size) <> <<"select 1", 0, 0::16>>) end
      name_too_long = %Supavisor.Errors.NameTooLongError{limit: 1024}
      too_large = &%Supavisor.Errors.MessageTooLargeError{tag: &1, limit: 1030}

      # A Close or Describe only has room for a name, so it's rejected once its length is known.
      for {bin, known_at, expected} <- [
            {message(?B, <<0, name.(1025)::binary, 0::48>>), 5 + 1 + 1025, name_too_long},
            {message(?B, <<name.(1025)::binary, 0, 0::48>>), 5 + 1025, name_too_long},
            {parse.(1025), 5 + 1025, name_too_long},
            {message(?C, <<?S, name.(1025)::binary>>), 5, too_large.(?C)},
            {message(?D, <<?P, name.(1025)::binary>>), 5, too_large.(?D)}
          ] do
        for at <- [known_at, byte_size(bin)] do
          assert {:error, ^expected} =
                   error = MessageStreamer.handle_packets(stream_state, binary_part(bin, 0, at))

          assert_valid_error(error)
        end

        assert {:ok, _, []} =
                 MessageStreamer.handle_packets(stream_state, binary_part(bin, 0, known_at - 1))
      end

      longest = [
        parse.(1024),
        message(?B, <<name.(1024)::binary, name.(1024)::binary, 0::48>>),
        message(?D, <<?S, name.(1024)::binary>>),
        message(?C, <<?S, name.(1024)::binary>>)
      ]

      assert {:ok, _, pkts} =
               MessageStreamer.handle_packets(stream_state, IO.iodata_to_binary(longest))

      assert length(pkts) == length(longest)
    end

    test "buffers a Parse, Describe and Close when only prepared statements are on", %{
      stream_state: stream_state
    } do
      stream_state =
        stream_state |> all_off() |> MessageStreamer.update_state(&%{&1 | translate?: true})

      describe = <<?D, 8::32, ?S, "s1", 0>>
      close = <<?C, 8::32, ?S, "s1", 0>>

      Enum.reduce(
        [{@named_parse, :parse_pkt}, {describe, :describe_pkt}, {close, :close_pkt}],
        stream_state,
        fn {bin, kind}, stream_state ->
          <<first::binary-size(6), second::binary>> = bin
          {:ok, stream_state, []} = MessageStreamer.handle_packets(stream_state, first)
          {:ok, stream_state, [pkt]} = MessageStreamer.handle_packets(stream_state, second)
          assert elem(pkt, 0) == kind
          stream_state
        end
      )
    end

    test "buffers a Parse or Query when the leak check is on", %{stream_state: stream_state} do
      stream_state = stream_state |> all_off() |> with_leak_action(:log)

      for bin <- [@named_parse, simple_query("SELECT 1")] do
        assert {[], [^bin], _} = split_send(stream_state, bin, 8)
      end
    end

    test "rejects a Parse over 1MB before buffering it", %{stream_state: stream_state} do
      translating =
        stream_state |> all_off() |> MessageStreamer.update_state(&%{&1 | translate?: true})

      leak_checking = stream_state |> all_off() |> with_leak_action(:log)

      for {stream_state, start} <- [
            {translating, <<"s1", 0>>},
            {leak_checking, <<0, "select 1", 0>>}
          ] do
        assert {:error, %Supavisor.Errors.MessageTooLargeError{tag: ?P, limit: 1_000_000}} =
                 error =
                 MessageStreamer.handle_packets(
                   stream_state,
                   <<?P, 1_000_001::32, start::binary>>
                 )

        assert_valid_error(error)

        assert {:ok, _, []} =
                 MessageStreamer.handle_packets(
                   stream_state,
                   <<?P, 1_000_000::32, start::binary>>
                 )
      end
    end

    test "streams an unnamed Parse, even over 1MB", %{stream_state: stream_state} do
      unnamed = <<?P, 1_000_001::32, 0, "select 1", 0>>

      translating =
        stream_state |> all_off() |> MessageStreamer.update_state(&%{&1 | translate?: true})

      assert {:ok, _, [^unnamed]} = MessageStreamer.handle_packets(translating, unnamed)
      assert {:ok, _, [^unnamed]} = MessageStreamer.handle_packets(all_off(stream_state), unnamed)
    end

    test "streams a Parse with a query too large to check, even over 1MB", %{
      stream_state: stream_state
    } do
      query = String.duplicate("x", 1025)
      bin = <<?P, 1_000_001::32, "s1", 0, query::binary>>
      leak_checking = stream_state |> all_off() |> with_leak_action(:error)

      log =
        capture_log(fn ->
          assert {:ok, _, [^bin]} = MessageStreamer.handle_packets(leak_checking, bin)
        end)

      assert log =~ "query larger than the 1024 byte limit"

      # Buffered until it's known whether the query can be checked.
      assert {:ok, _, []} =
               MessageStreamer.handle_packets(leak_checking, binary_part(bin, 0, 1032))
    end

    # Otherwise the translated message would declare a length that doesn't match its content.
    test "rejects malformed prepared statement messages", %{stream_state: stream_state} do
      {:ok, stream_state, _} = MessageStreamer.handle_packets(stream_state, @named_parse)

      for {tag, payloads} <- [
            {?P, ["", "s1"]},
            {?B, ["", "s1", <<0, "s1">>]},
            {?C, ["", "S", <<?S, "s1">>, <<?S, "s1", 0, "junk">>, <<?X, 0>>]},
            {?D, ["", "S", <<?S, "s1">>, <<?S, "s1", 0, "junk">>, <<?X, 0>>]}
          ],
          payload <- payloads do
        assert {:error, %Supavisor.Errors.MalformedMessageError{tag: ^tag}} =
                 error = MessageStreamer.handle_packets(stream_state, message(tag, payload))

        assert_valid_error(error)
      end
    end

    test "streams a Query too large to be checked, with a warning", %{
      stream_state: stream_state
    } do
      stream_state = all_off(stream_state)

      for stream_state <- [
            with_leak_action(stream_state, :error),
            with_simple_query_prepare_check(stream_state)
          ] do
        bin = simple_query(padded_query("SELECT 1; --", 1025))

        log =
          capture_log(fn ->
            {first, second, forwarded} = split_send(stream_state, bin, 5)
            assert first == [binary_part(bin, 0, 5)]
            assert IO.iodata_to_binary([first, second]) == bin
            assert forwarded == [?Q]
          end)

        assert log =~ "query of 1025 bytes, larger than the 1024 byte limit"

        # Small enough to be checked.
        bin = simple_query(padded_query("SELECT 1; --", 1024))
        assert {[], [^bin], [?Q]} = split_send(stream_state, bin, 5)
      end
    end

    test "buffers a Query when the prepare check is on", %{stream_state: stream_state} do
      stream_state = stream_state |> all_off() |> with_simple_query_prepare_check()
      bin = simple_query("SELECT 1")

      assert {[], [^bin], _} = split_send(stream_state, bin, 8)
    end
  end
end
