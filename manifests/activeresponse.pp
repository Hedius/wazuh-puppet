# Copyright (C) 2015, Wazuh Inc.
# @summary One `<active-response>` block of the agent configuration.
#
# @param active_response_name
#   Title of the concat fragment.
# @param active_response_disabled
#   Disable active response.
# @param active_response_linux_ca_store
#   CA store of WPK upgrades on Linux.
# @param active_response_windows_ca_store
#   CA store of WPK upgrades on Windows.
# @param active_response_ca_verification
#   Verify WPK packages against the CA store.
# @param active_response_command
#   Command to run.
# @param active_response_location
#   Where to run the command.
# @param active_response_level
#   Minimum alert level.
# @param active_response_agent_id
#   Agent that runs the command.
# @param active_response_rules_id
#   Rules that trigger the command.
# @param active_response_timeout
#   Seconds until the command is reverted.
# @param active_response_allowlist
#   Addresses or networks (IP or CIDR, no names) no active response may target.
#   Agent 5.x only; the manager endpoint and loopback are always protected.
# @param active_response_repeated_offenders
#   Timeouts in minutes for repeated offenders.
# @param target_arg
#   Concat target.
# @param order_arg
#   Order of the fragment.
# @param before_arg
#   Resources the fragment comes before.
# @param content_arg
#   EPP template of the block. It receives the parameters of
#   `wazuh/fragments/_activeresponse.epp`.
define wazuh::activeresponse (
  String[1] $active_response_name                                 = 'Rendering active-response template',
  Optional[Wazuh::Yesno] $active_response_disabled                = undef,
  Optional[String[1]] $active_response_linux_ca_store             = undef,
  Optional[String[1]] $active_response_windows_ca_store           = undef,
  Optional[Wazuh::Yesno] $active_response_ca_verification         = undef,
  Optional[String[1]] $active_response_command                    = undef,
  Optional[String[1]] $active_response_location                   = undef,
  Optional[Wazuh::Number] $active_response_level                  = undef,
  Optional[Wazuh::Number] $active_response_agent_id               = undef,
  Array[Wazuh::Number] $active_response_rules_id                  = [],
  Optional[Wazuh::Number] $active_response_timeout                = undef,
  Array[Wazuh::Number] $active_response_repeated_offenders        = [],
  Array[Stdlib::IP::Address] $active_response_allowlist          = [],
  String[1] $target_arg                                           = 'agent_ossec.conf',
  Variant[Integer, String[1]] $order_arg                          = 80,
  Any $before_arg                                                 = undef,
  String[1] $content_arg                                          = 'wazuh/fragments/_activeresponse.epp'
) {
  concat::fragment { $active_response_name:
    target  => $target_arg,
    order   => $order_arg,
    before  => $before_arg,
    content => epp($content_arg, {
      kernel             => $facts['kernel'],
      disabled           => $active_response_disabled,
      windows_ca_store   => $active_response_windows_ca_store,
      linux_ca_store     => $active_response_linux_ca_store,
      ca_verification    => $active_response_ca_verification,
      command            => $active_response_command,
      location           => $active_response_location,
      level              => $active_response_level,
      agent_id           => $active_response_agent_id,
      rules_id           => $active_response_rules_id,
      timeout            => $active_response_timeout,
      repeated_offenders => $active_response_repeated_offenders,
      allowlist          => $active_response_allowlist,
    }),
  }
}
