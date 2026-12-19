defmodule Supavisor.TLSHandshake do
  @moduledoc """
  `:ssl.handshake/3` for an accepted `:gen_tcp` socket, but with each connection's process tree
  started under a partitioned supervisor instead of ssl's single `tls_connection_sup`.

  Every handshake makes a synchronous `start_child` on that supervisor, which returns only after
  the new child has been scheduled and acked. When the schedulers are saturated each start waits
  in the run queue, so one supervisor caps the handshake rate below the arrival rate and its
  mailbox grows until the node stops accepting TLS connections.

  Ported from ssl 11.7.9 (OTP 29.1.3), and relies on ssl internals, so it must be rechecked on
  every OTP upgrade. Each function names the one it ports, and the code follows the source,
  except for:

    * `start_connection_tree/3`, which starts non-distribution connections under a partition of
      `#{inspect(__MODULE__)}.Supervisor` instead of `tls_connection_sup`, and drops a start the
      partition takes while its queue isn't draining (see `OverloadProtection`). It then throws
      `{:error, :overloaded}`, which `handshake/3` returns.
    * Option processing. `ssl:handshake/3` processes the options on every call, with
      `ssl_config:handle_options/4`. Instead, `handle_options/1` processes them once, ahead of
      time, with `ssl_config:handle_options/3`, which runs the same processing without a socket.
      `handshake/3` takes the result and does what `ssl_config:handle_options/4,5` do with the
      socket: choose the transport callbacks and compute the emulated options. Where `/5` uses
      the socket for more than that, the port differs: it doesn't do the check that a
      certificate or an anonymous cipher suite is configured, and it does check that the PEM
      files in the options exist and load (so a missing file fails `handle_options/1` instead of
      each handshake). When the options have no `log_level`, ssl's logger level is read once,
      by `handle_options/1`.
  """

  @ported_ssl_vsn ~c"11.7.9"

  :application.load(:ssl)

  if Application.spec(:ssl, :vsn) != @ported_ssl_vsn do
    raise CompileError,
      description:
        "#{inspect(__MODULE__)} requires ssl #{@ported_ssl_vsn}, " <>
          "but ssl is #{Application.spec(:ssl, :vsn)}"
  end

  require Record

  Record.defrecordp(:config, Record.extract(:config, from_lib: "ssl/src/ssl_internal.hrl"))

  alias __MODULE__.OverloadProtection

  @sup __MODULE__.Supervisor

  def child_spec(_) do
    PartitionSupervisor.child_spec(child_spec: DynamicSupervisor, name: @sup)
  end

  @doc """
  The TLS record to send on the plain socket when `handshake/3` fails with
  `{:error, :overloaded}`: a fatal `internal_error` alert. The client has been told to start TLS,
  so it reads this as the server refusing the handshake.
  """
  @spec overloaded_alert() :: binary()
  # Record: type alert (21), version 3.3, length 2. Alert: level fatal (2), internal_error (80).
  def overloaded_alert, do: <<21, 3, 3, 0, 2, 2, 80>>

  @typedoc """
  Server options processed by `handle_options/1`: ssl's config, and the options as given, which
  `handshake/3` reads the emulated options from.
  """
  @opaque options :: {record(:config), [:ssl.tls_server_option()]}

  @doc """
  Processes server options for `handshake/3`, which `:ssl.handshake/3` does on every call.
  `ssl_config:handle_options/3` throws instead of returning an error.
  """
  @spec handle_options([:ssl.tls_server_option()]) :: options()
  def handle_options(ssl_options) do
    {:ok, config} = :ssl_config.handle_options(ssl_options, :server, :undefined)
    # From ssl_config:split_options/2, which ssl_config:handle_options/5 reads the emulated
    # options from. Its other steps don't change those.
    {config, :proplists.expand([binary: [mode: :binary], list: [mode: :list]], ssl_options)}
  end

  # Port of ssl:handshake/3, the clause for a socket that isn't an #sslsocket{}, with the options
  # processed by handle_options/1.
  @spec handshake(:gen_tcp.socket(), options(), timeout()) ::
          {:ok, :ssl.sslsocket()} | {:ok, :ssl.sslsocket(), map()} | {:error, term()}
  def handshake(socket, {config, ssl_options}, timeout)
      when (is_integer(timeout) and timeout >= 0) or timeout == :infinity do
    :tls_gen_connection = connection_cb(ssl_options)
    {:ok, config} = handle_options(socket, config, ssl_options)
    upgrade(:server, socket, config, timeout)
  catch
    :error, {:badmatch, _} -> {:error, {:dtls_upgrade, :notsup}}
    :throw, {:error, _reason} = error -> error
  end

  # Port of ssl:connection_cb/1.
  defp connection_cb(:tls), do: :tls_gen_connection
  defp connection_cb(:dtls), do: :dtls_gen_connection
  defp connection_cb(opts), do: connection_cb(:proplists.get_value(:protocol, opts, :tls))

  # Port of ssl_config:handle_options/4.
  defp handle_options(socket, config, opts) do
    cb_info = handle_option_cb_info(opts, :tls, socket)
    transport = elem(cb_info, 0)
    handle_options(transport, socket, config, opts)
  end

  # Port of the part of ssl_config:handle_options/5 that the port does with the socket: the
  # transport callbacks and the emulated options. The inet options stay as handle_options/1
  # computed them, since tls_socket:upgrade/4's server clause doesn't use them.
  defp handle_options(transport0, socket, config(ssl: %{protocol: protocol}) = config, opts0) do
    cb_info = handle_option_cb_info(opts0, protocol, socket)

    transport =
      case transport0 do
        :undefined -> elem(cb_info, 0)
        _else -> transport0
      end

    emulated = emulated_options(transport, socket, protocol, opts0)
    {:ok, config(config, emulated: emulated, transport_info: cb_info)}
  end

  # Port of ssl_config:handle_option_cb_info/3.
  defp handle_option_cb_info(options, :tls, {:"$socket", _}),
    do: handle_option_cb_info(options, :tls_socket)

  defp handle_option_cb_info(options, protocol, _), do: handle_option_cb_info(options, protocol)

  # Port of ssl_config:handle_option_cb_info/2.
  defp handle_option_cb_info(options, protocol) do
    cb_info = :proplists.get_value(:cb_info, options, default_cb_info(protocol))
    handle_cb_info(cb_info)
  end

  # Port of ssl_config:default_cb_info/1.
  defp default_cb_info(:tls_socket), do: :tls_socket_tcp.cb_info()
  defp default_cb_info(:tls), do: {:gen_tcp, :tcp, :tcp_closed, :tcp_error, :tcp_passive}
  defp default_cb_info(:dtls), do: {:gen_udp, :udp, :udp_closed, :udp_error, :udp_passive}

  # Port of ssl_config:handle_cb_info/1.
  defp handle_cb_info({v1, v2, v3, v4}),
    do: {v1, v2, v3, v4, :erlang.list_to_atom(:erlang.atom_to_list(v2) ++ ~c"_passive")}

  defp handle_cb_info(cb_info) when tuple_size(cb_info) == 5, do: cb_info
  defp handle_cb_info(cb_info), do: option_error(:cb_info, cb_info)

  # Port of ssl_config:option_error/2, with throw_error/1 inlined.
  defp option_error(tag, what), do: throw({:error, {:options, {tag, what}}})

  # Port of ssl_config:emulated_options/4, the clause for a socket, without the inet options
  # (see handle_options/4).
  defp emulated_options(transport, socket, _protocol, opts) do
    emulated_options = :tls_socket.emulated_options(transport)

    {:ok, inherited} =
      case socket do
        {:"$socket", _} ->
          # This can't be set on a socket socket, so set Inherited the only possibly defaults.
          {:ok, :tls_socket.internal_inet_values(:tcp)}

        _ ->
          :tls_socket.getopts(transport, socket, emulated_options)
      end

    get = fn key ->
      {key, :proplists.get_value(key, opts, :proplists.get_value(key, inherited))}
    end

    for key <- emulated_options, do: get.(key)
  end

  # Port of tls_socket:upgrade/4, the server clause.
  defp upgrade(
         :server,
         socket,
         config(transport_info: cb_info, ssl: ssl_opts, emulated: em_opts),
         timeout
       ) do
    transport = elem(cb_info, 0)
    :ok = :tls_socket.setopts(transport, socket, :tls_socket.internal_inet_values(transport))
    {:ok, port} = :tls_socket.port(transport, socket)
    {:ok, session_id_handle} = session_id_tracker(:ssl_unknown_listener, ssl_opts)
    trackers = [{:session_id_tracker, session_id_handle}]

    {:ok, ssocket} =
      start_tls_server_connection(ssl_opts, port, socket, em_opts, trackers, cb_info)

    :ssl_gen_statem.handshake(ssocket, timeout)
  end

  # Port of tls_socket:session_id_tracker/2, the clauses that apply to ssl_unknown_listener.
  defp session_id_tracker(_, %{versions: [{3, 4}]}), do: {:ok, :not_relevant}

  defp session_id_tracker(_, %{erl_dist: true}),
    do: :ssl_upgrade_server_session_cache_sup.start_child(:dist)

  defp session_id_tracker(:ssl_unknown_listener, _),
    do: :ssl_upgrade_server_session_cache_sup.start_child(:normal)

  # Port of tls_socket:start_tls_server_connection/6.
  defp start_tls_server_connection(ssl_opts, port, socket, em_opts, trackers, cb_info) do
    options = {ssl_opts, em_opts, trackers}
    start_fsm(port, socket, options, self(), cb_info, :infinity)
  catch
    :exit, {:noproc, _} -> {:error, :ssl_not_started}
  end

  # Port of tls_gen_connection:start_fsm/6.
  defp start_fsm(port, socket, {ssl_opts, _, _trackers} = opts, user, cb_info, _timeout) do
    erl_dist = Map.get(ssl_opts, :erl_dist, false)
    sender_spawn_opts = Map.get(ssl_opts, :sender_spawn_opts, [])
    sender_options = handle_sender_options(erl_dist, sender_spawn_opts)

    {:ok, dyn_sup} =
      start_connection_tree(
        erl_dist,
        sender_options,
        [:server, ~c"localhost", port, socket, opts, user, cb_info]
      )

    {:ok, {_, receiver, _, _}} = :supervisor.which_child(dyn_sup, :receiver)

    receive do
      {^receiver, :user_socket, user_socket} ->
        :ssl_gen_statem.socket_control(user_socket)
    end
  end

  # Port of tls_gen_connection:handle_sender_options/2.
  defp handle_sender_options(erl_dist, spawn_opts) do
    case erl_dist do
      true ->
        [[{:spawn_opt, [{:priority, :max} | :proplists.delete(:priority, spawn_opts)]}]]

      false ->
        [[{:spawn_opt, spawn_opts}]]
    end
  end

  # Port of tls_gen_connection:start_connection_tree/3, with non-distribution connections
  # started under a partition of this module's supervisor instead of tls_connection_sup.
  defp start_connection_tree(is_erl_dist, sender_opts, receiver_opts) do
    case is_erl_dist do
      false ->
        # tls_connection_sup's child spec, with the start going through start_dyn_sup/3, and
        # the defaults it relies on for shutdown and modules made explicit.
        child_spec = %{
          id: :undefined,
          start:
            {__MODULE__, :start_dyn_sup, [System.monotonic_time(), sender_opts, receiver_opts]},
          restart: :temporary,
          type: :supervisor,
          shutdown: :infinity,
          modules: [:tls_dyn_connection_sup]
        }

        case DynamicSupervisor.start_child(
               {:via, PartitionSupervisor, {@sup, self()}},
               child_spec
             ) do
          # A start the partition dropped. Thrown, as ssl:handshake/3 returns a thrown error as is.
          :ignore -> throw({:error, :overloaded})
          result -> result
        end

      true ->
        :tls_connection_sup.start_child_dist([sender_opts, receiver_opts])
    end
  end

  # Runs in the partition, when it takes the start from its queue. `sent` is when the caller
  # queued it. A dropped start (see OverloadProtection) skips the wait for the child's ack (which
  # scans the partition's whole queue) and the work on the handshake. tls_dyn_connection_sup
  # takes its caller, the partition, as the parent its receiver waits for options from.
  @doc false
  def start_dyn_sup(sent, sender_opts, receiver_opts) do
    now = System.monotonic_time()

    if OverloadProtection.drop?(now, now - sent),
      do: :ignore,
      else: :tls_dyn_connection_sup.start_link(sender_opts, receiver_opts)
  end
end
