defmodule Supavisor.PromEx.Plugins.UpstreamTLS do
  @moduledoc """
  PromEx plugin counting upstream TLS connections whose certificate doesn't
  match the hostname, see `Supavisor.UpstreamTLS`.
  """

  use PromEx.Plugin

  @impl true
  def event_metrics(_opts) do
    Event.build(
      :supavisor_upstream_tls_event_metrics,
      [
        counter(
          [:supavisor, :upstream_tls, :hostname_mismatch],
          event_name: [:supavisor, :upstream_tls, :hostname_mismatch],
          description:
            "Count of upstream TLS connections whose certificate doesn't match the hostname."
        )
      ]
    )
  end
end
