# Copyright (C) 2015, Wazuh Inc.

# Puppet class that installs and manages the Wazuh agent
#
# Manages 4.14 and 5.x agents: `agent_package_version` decides which. A 5.x
# agent gets the 5.x connection block (`<agent><manager><endpoint>`, port 1517),
# the manager CA as its trust anchor, and enrolls with an enrollment token or
# with the shared password from an explicit `authorization_pass_path`. Options
# that 5.x only warns about (labels, client_buffer, the cis-cat, osquery and
# open-scap wodles, several rootcheck, syscheck and sca options) are left out.
# Keep the 4.x branch until the last agent runs 5.x.
#
# @param clean_registration
#   Wipes the auth key. -> Set this to true if you want to switch to a different server / reregister.
# @param manager_ca
#   5.x: the manager CA (PEM, `/etc/wazuh-manager/certs/root-ca.pem` on the
#   manager), written once as the agent's trust anchor. The agent then verifies
#   the manager (`full`) and follows later CA rotations by itself, so Puppet
#   never replaces the file.
# @param enrollment_token
#   5.x: enrollment token minted on the manager, used once when the agent has no key.
# @param manager_https_port
#   5.x: port of the manager's HTTPS listener.
# @param manager_endpoint_prefix
#   5.x: URL prefix of the manager's HTTPS listener. Undef uses the agent's default
#   (`wazuh-manager`); an empty string serves no prefix.
# @param ssl_verification_mode
#   5.x: `<agent><ssl><verification_mode>`. Undef lets the agent decide
#   (`full` once the trust anchor exists).
# @param office365
#   `<office365>` blocks, keyed by an id (see Wazuh::Office365). In Wazuh 5.0
#   the Office 365 module runs on an agent; the manager no longer has it.
# @param ms_graph
#   `<ms-graph>` blocks, keyed by an id (see Wazuh::MS_Graph). In Wazuh 5.0 the
#   Microsoft Graph module runs on an agent; the manager no longer has it.
class wazuh::agent (

  # Versioning and package names

  String $agent_package_version      = $wazuh::params_agent::agent_package_version,
  $agent_package_revision            = $wazuh::params_agent::agent_package_revision,
  String $agent_package_name         = $wazuh::params_agent::agent_package_name,
  String $agent_service_name         = $wazuh::params_agent::agent_service_name,
  $agent_service_ensure              = $wazuh::params_agent::agent_service_ensure,
  $agent_msi_download_location       = $wazuh::params_agent::agent_msi_download_location,

  # Authd registration options
  $manage_client_keys                              = $wazuh::params_agent::manage_client_keys,
  Optional[String] $agent_name                     = $wazuh::params_agent::agent_name,
  Optional[String] $agent_group                    = $wazuh::params_agent::agent_group,
  $agent_address                                   = $wazuh::params_agent::agent_address,
  Optional[String] $wazuh_agent_cert               = $wazuh::params_agent::wazuh_agent_cert,
  Optional[String] $wazuh_agent_key                = $wazuh::params_agent::wazuh_agent_key,
  Optional[String] $wazuh_agent_cert_path          = $wazuh::params_agent::wazuh_agent_cert_path,
  Optional[String] $wazuh_agent_key_path           = $wazuh::params_agent::wazuh_agent_key_path,
  $agent_auth_password                             = $wazuh::params_agent::agent_auth_password,
  Optional[String] $wazuh_manager_root_ca_pem      = $wazuh::params_agent::wazuh_manager_root_ca_pem,
  Optional[String] $wazuh_manager_root_ca_pem_path = $wazuh::params_agent::wazuh_manager_root_ca_pem_path,

  ## ossec.conf generation parameters
  # Generation variables
  $configure_rootcheck               = $wazuh::params_agent::configure_rootcheck,
  $configure_wodle_openscap          = $wazuh::params_agent::configure_wodle_openscap,
  $configure_wodle_cis_cat           = $wazuh::params_agent::configure_wodle_cis_cat,
  $configure_wodle_osquery           = $wazuh::params_agent::configure_wodle_osquery,
  $configure_wodle_syscollector      = $wazuh::params_agent::configure_wodle_syscollector,
  $configure_wodle_docker_listener   = $wazuh::params_agent::configure_wodle_docker_listener,
  $configure_sca                     = $wazuh::params_agent::configure_sca,
  $configure_syscheck                = $wazuh::params_agent::configure_syscheck,
  $configure_localfile               = $wazuh::params_agent::configure_localfile,
  $configure_active_response         = $wazuh::params_agent::configure_active_response,

  # Templates paths
  $ossec_conf_template                  = $wazuh::params_agent::ossec_conf_template,
  $ossec_rootcheck_template             = $wazuh::params_agent::ossec_rootcheck_template,
  $ossec_wodle_openscap_template        = $wazuh::params_agent::ossec_wodle_openscap_template,
  $ossec_wodle_cis_cat_template         = $wazuh::params_agent::ossec_wodle_cis_cat_template,
  $ossec_wodle_osquery_template         = $wazuh::params_agent::ossec_wodle_osquery_template,
  $ossec_wodle_syscollector_template    = $wazuh::params_agent::ossec_wodle_syscollector_template,
  $ossec_wodle_docker_listener_template = $wazuh::params_agent::ossec_wodle_docker_listener_template,
  $ossec_sca_template                   = $wazuh::params_agent::ossec_sca_template,
  $ossec_syscheck_template              = $wazuh::params_agent::ossec_syscheck_template,
  $ossec_localfile_template             = $wazuh::params_agent::ossec_localfile_template,
  $ossec_active_response_template       = $wazuh::params_agent::ossec_active_response_template,
  $ossec_labels_template                = $wazuh::params_agent::ossec_labels_template,

  # Server configuration
  $wazuh_register_endpoint           = $wazuh::params_agent::wazuh_register_endpoint,
  $wazuh_reporting_endpoint          = $wazuh::params_agent::wazuh_reporting_endpoint,
  Stdlib::Port $ossec_port           = $wazuh::params_agent::ossec_port,
  Stdlib::Port $ossec_auth_port      = $wazuh::params_agent::ossec_auth_port,
  $ossec_protocol                    = $wazuh::params_agent::ossec_protocol,
  $wazuh_max_retries                 = $wazuh::params_agent::wazuh_max_retries,
  $wazuh_retry_interval              = $wazuh::params_agent::wazuh_retry_interval,
  Optional[String] $ossec_config_ubuntu_profiles = $wazuh::params_agent::ossec_config_ubuntu_profiles,
  Optional[String] $ossec_config_centos_profiles = $wazuh::params_agent::ossec_config_centos_profiles,
  $ossec_notify_time                 = $wazuh::params_agent::ossec_notify_time,
  $ossec_time_reconnect              = $wazuh::params_agent::ossec_time_reconnect,
  $ossec_auto_restart                = $wazuh::params_agent::ossec_auto_restart,
  $ossec_crypto_method               = $wazuh::params_agent::ossec_crypto_method,
  $client_buffer_disabled            = $wazuh::params_agent::client_buffer_disabled,
  $client_buffer_queue_size          = $wazuh::params_agent::client_buffer_queue_size,
  $client_buffer_events_per_second   = $wazuh::params_agent::client_buffer_events_per_second,

  # Auto enrollment configuration
  $wazuh_enrollment_enabled          = $wazuh::params_agent::wazuh_enrollment_enabled,
  $wazuh_enrollment_manager_address  = $wazuh::params_agent::wazuh_enrollment_manager_address,
  $wazuh_enrollment_port             = $wazuh::params_agent::wazuh_enrollment_port,
  $wazuh_enrollment_agent_name       = $wazuh::params_agent::wazuh_enrollment_agent_name,
  $wazuh_enrollment_groups           = $wazuh::params_agent::wazuh_enrollment_groups,
  $wazuh_enrollment_agent_address    = $wazuh::params_agent::wazuh_enrollment_agent_address,
  $wazuh_enrollment_ssl_cipher       = $wazuh::params_agent::wazuh_enrollment_ssl_cipher,
  $wazuh_enrollment_server_ca_path   = $wazuh::params_agent::wazuh_enrollment_server_ca_path,
  $wazuh_enrollment_agent_cert_path  = $wazuh::params_agent::wazuh_enrollment_agent_cert_path,
  $wazuh_enrollment_agent_key_path   = $wazuh::params_agent::wazuh_enrollment_agent_key_path,
  $wazuh_enrollment_auth_pass        = $wazuh::params_agent::wazuh_enrollment_auth_pass,
  $wazuh_enrollment_auth_pass_path   = $wazuh::params_agent::wazuh_enrollment_auth_pass_path,
  $wazuh_enrollment_auto_method      = $wazuh::params_agent::wazuh_enrollment_auto_method,
  $wazuh_delay_after_enrollment      = $wazuh::params_agent::wazuh_delay_after_enrollment,
  $wazuh_enrollment_use_source_ip    = $wazuh::params_agent::wazuh_enrollment_use_source_ip,

  # Rootcheck
  $ossec_rootcheck_disabled           = $wazuh::params_agent::ossec_rootcheck_disabled,
  $ossec_rootcheck_check_files        = $wazuh::params_agent::ossec_rootcheck_check_files,
  $ossec_rootcheck_check_trojans      = $wazuh::params_agent::ossec_rootcheck_check_trojans,
  $ossec_rootcheck_check_dev          = $wazuh::params_agent::ossec_rootcheck_check_dev,
  $ossec_rootcheck_check_sys          = $wazuh::params_agent::ossec_rootcheck_check_sys,
  $ossec_rootcheck_check_pids         = $wazuh::params_agent::ossec_rootcheck_check_pids,
  $ossec_rootcheck_check_ports        = $wazuh::params_agent::ossec_rootcheck_check_ports,
  $ossec_rootcheck_check_if           = $wazuh::params_agent::ossec_rootcheck_check_if,
  $ossec_rootcheck_frequency          = $wazuh::params_agent::ossec_rootcheck_frequency,
  $ossec_rootcheck_ignore_list        = $wazuh::params_agent::ossec_rootcheck_ignore_list,
  $ossec_rootcheck_ignore_sregex_list = $wazuh::params_agent::ossec_rootcheck_ignore_sregex_list,
  $ossec_rootcheck_rootkit_files      = $wazuh::params_agent::ossec_rootcheck_rootkit_files,
  $ossec_rootcheck_rootkit_trojans    = $wazuh::params_agent::ossec_rootcheck_rootkit_trojans,
  $ossec_rootcheck_skip_nfs           = $wazuh::params_agent::ossec_rootcheck_skip_nfs,
  $ossec_rootcheck_system_audit      = $wazuh::params_agent::ossec_rootcheck_system_audit,

  # rootcheck windows
  $ossec_rootcheck_windows_disabled        = $wazuh::params_agent::ossec_rootcheck_windows_disabled,
  $ossec_rootcheck_windows_windows_apps    = $wazuh::params_agent::ossec_rootcheck_windows_windows_apps,
  $ossec_rootcheck_windows_windows_malware = $wazuh::params_agent::ossec_rootcheck_windows_windows_malware,

  # SCA

  ## Amazon
  $sca_amazon_enabled = $wazuh::params_agent::sca_amazon_enabled,
  $sca_amazon_scan_on_start = $wazuh::params_agent::sca_amazon_scan_on_start,
  $sca_amazon_interval = $wazuh::params_agent::sca_amazon_interval,
  $sca_amazon_skip_nfs = $wazuh::params_agent::sca_amazon_skip_nfs,
  $sca_amazon_policies = $wazuh::params_agent::sca_amazon_policies,

  ## RHEL
  $sca_rhel_enabled = $wazuh::params_agent::sca_rhel_enabled,
  $sca_rhel_scan_on_start = $wazuh::params_agent::sca_rhel_scan_on_start,
  $sca_rhel_interval = $wazuh::params_agent::sca_rhel_interval,
  $sca_rhel_skip_nfs = $wazuh::params_agent::sca_rhel_skip_nfs,
  $sca_rhel_policies = $wazuh::params_agent::sca_rhel_policies,

  ## <Linux else>
  $sca_else_enabled = $wazuh::params_agent::sca_else_enabled,
  $sca_else_scan_on_start = $wazuh::params_agent::sca_else_scan_on_start,
  $sca_else_interval = $wazuh::params_agent::sca_else_interval,
  $sca_else_skip_nfs = $wazuh::params_agent::sca_else_skip_nfs,
  $sca_else_policies = $wazuh::params_agent::sca_else_policies,

  $sca_windows_enabled = $wazuh::params_agent::sca_windows_enabled,
  $sca_windows_scan_on_start = $wazuh::params_agent::sca_windows_scan_on_start,
  $sca_windows_interval = $wazuh::params_agent::sca_windows_interval,
  $sca_windows_skip_nfs = $wazuh::params_agent::sca_windows_skip_nfs,
  $sca_windows_policies = $wazuh::params_agent::sca_windows_policies,

  ## Wodles

  # Openscap
  $wodle_openscap_disabled           = $wazuh::params_agent::wodle_openscap_disabled,
  $wodle_openscap_timeout            = $wazuh::params_agent::wodle_openscap_timeout,
  $wodle_openscap_interval           = $wazuh::params_agent::wodle_openscap_interval,
  $wodle_openscap_scan_on_start      = $wazuh::params_agent::wodle_openscap_scan_on_start,

  # Ciscat
  $wodle_ciscat_disabled             = $wazuh::params_agent::wodle_ciscat_disabled,
  $wodle_ciscat_timeout              = $wazuh::params_agent::wodle_ciscat_timeout,
  $wodle_ciscat_interval             = $wazuh::params_agent::wodle_ciscat_interval,
  $wodle_ciscat_scan_on_start        = $wazuh::params_agent::wodle_ciscat_scan_on_start,
  $wodle_ciscat_java_path            = $wazuh::params_agent::wodle_ciscat_java_path,
  $wodle_ciscat_ciscat_path          = $wazuh::params_agent::wodle_ciscat_ciscat_path,

  #Osquery

  $wodle_osquery_disabled            = $wazuh::params_agent::wodle_osquery_disabled,
  $wodle_osquery_run_daemon          = $wazuh::params_agent::wodle_osquery_run_daemon,
  $wodle_osquery_bin_path            = $wazuh::params_agent::wodle_osquery_bin_path,
  $wodle_osquery_log_path            = $wazuh::params_agent::wodle_osquery_log_path,
  $wodle_osquery_config_path         = $wazuh::params_agent::wodle_osquery_config_path,
  $wodle_osquery_add_labels          = $wazuh::params_agent::wodle_osquery_add_labels,

  # Syscollector

  $wodle_syscollector_disabled       = $wazuh::params_agent::wodle_syscollector_disabled,
  $wodle_syscollector_interval       = $wazuh::params_agent::wodle_syscollector_interval,
  $wodle_syscollector_scan_on_start  = $wazuh::params_agent::wodle_syscollector_scan_on_start,
  $wodle_syscollector_hardware       = $wazuh::params_agent::wodle_syscollector_hardware,
  $wodle_syscollector_os             = $wazuh::params_agent::wodle_syscollector_os,
  $wodle_syscollector_network        = $wazuh::params_agent::wodle_syscollector_network,
  $wodle_syscollector_packages       = $wazuh::params_agent::wodle_syscollector_packages,
  $wodle_syscollector_ports          = $wazuh::params_agent::wodle_syscollector_ports,
  $wodle_syscollector_processes      = $wazuh::params_agent::wodle_syscollector_processes,
  $wodle_syscollector_hotfixes       = $wazuh::params_agent::wodle_syscollector_hotfixes,

  # Docker-listener
  $wodle_docker_listener_disabled    = $wazuh::params_agent::wodle_docker_listener_disabled,

  # Localfile
  $ossec_local_files                 = $wazuh::params_agent::default_local_files,

  # Syscheck
  $ossec_syscheck_disabled           = $wazuh::params_agent::ossec_syscheck_disabled,
  $ossec_syscheck_frequency          = $wazuh::params_agent::ossec_syscheck_frequency,
  $ossec_syscheck_scan_on_start      = $wazuh::params_agent::ossec_syscheck_scan_on_start,
  $ossec_syscheck_auto_ignore        = $wazuh::params_agent::ossec_syscheck_auto_ignore,
  $ossec_syscheck_directories_1      = $wazuh::params_agent::ossec_syscheck_directories_1,
  $ossec_syscheck_directories_2      = $wazuh::params_agent::ossec_syscheck_directories_2,

  $ossec_syscheck_report_changes_directories_1            = $wazuh::params_agent::ossec_syscheck_report_changes_directories_1,
  $ossec_syscheck_whodata_directories_1            = $wazuh::params_agent::ossec_syscheck_whodata_directories_1,
  $ossec_syscheck_realtime_directories_1           = $wazuh::params_agent::ossec_syscheck_realtime_directories_1,
  $ossec_syscheck_report_changes_directories_2         = $wazuh::params_agent::ossec_syscheck_report_changes_directories_2,
  $ossec_syscheck_whodata_directories_2            = $wazuh::params_agent::ossec_syscheck_whodata_directories_2,
  $ossec_syscheck_realtime_directories_2           = $wazuh::params_agent::ossec_syscheck_realtime_directories_2,
  $ossec_syscheck_ignore_list        = $wazuh::params_agent::ossec_syscheck_ignore_list,
  $ossec_syscheck_ignore_type_1      = $wazuh::params_agent::ossec_syscheck_ignore_type_1,
  $ossec_syscheck_ignore_type_2      = $wazuh::params_agent::ossec_syscheck_ignore_type_2,
  $ossec_syscheck_max_eps                      = $wazuh::params_agent::ossec_syscheck_max_eps,
  $ossec_syscheck_process_priority             = $wazuh::params_agent::ossec_syscheck_process_priority,
  $ossec_syscheck_synchronization_enabled      = $wazuh::params_agent::ossec_syscheck_synchronization_enabled,
  $ossec_syscheck_synchronization_interval     = $wazuh::params_agent::ossec_syscheck_synchronization_interval,
  $ossec_syscheck_synchronization_max_eps      = $wazuh::params_agent::ossec_syscheck_synchronization_max_eps,
  $ossec_syscheck_synchronization_max_interval = $wazuh::params_agent::ossec_syscheck_synchronization_max_interval,
  $ossec_syscheck_nodiff             = $wazuh::params_agent::ossec_syscheck_nodiff,
  $ossec_syscheck_skip_nfs           = $wazuh::params_agent::ossec_syscheck_skip_nfs,
  $ossec_syscheck_windows_audit_interval      = $wazuh::params_agent::windows_audit_interval,

  # Audit
  $audit_manage_rules                = $wazuh::params_agent::audit_manage_rules,
  $audit_buffer_bytes                = $wazuh::params_agent::audit_buffer_bytes,
  $audit_backlog_wait_time           = $wazuh::params_agent::audit_backlog_wait_time,
  $audit_rules                       = $wazuh::params_agent::audit_rules,

  # active-response
  $ossec_active_response_disabled             =  $wazuh::params_agent::active_response_disabled,
  $ossec_active_response_linux_ca_store       =  $wazuh::params_agent::active_response_linux_ca_store,
  $ossec_active_response_ca_verification      =  $wazuh::params_agent::active_response_ca_verification,
  $ossec_active_response_repeated_offenders   =  $wazuh::params_agent::active_response_repeated_offenders,
  Array[Stdlib::IP::Address] $ossec_active_response_allowlist = $wazuh::params_agent::active_response_allowlist,

  # Agent Labels
  Hash[String,
    Variant[
      String,
      Struct[{
          hidden => Optional[Enum['yes', 'no']],
          value => String
        }
      ]
    ]
  ] $ossec_labels = $wazuh::params_agent::ossec_labels,

  ## Selinux
  $selinux                           = $wazuh::params_agent::selinux,
  $manage_firewall                   = $wazuh::params_agent::manage_firewall,

  ## Windows

  $download_path                     = $wazuh::params_agent::download_path,

  # Logging
  $logging_log_format                = $wazuh::params_agent::logging_log_format,

  # Clean registration
  Boolean $clean_registration        = false,

  # Wazuh 5.x agents
  Optional[String[1]] $manager_ca                = $wazuh::params_agent::manager_ca,
  Optional[Wazuh::Secret] $enrollment_token      = $wazuh::params_agent::enrollment_token,
  Stdlib::Port $manager_https_port               = $wazuh::params_agent::manager_https_port,
  Optional[String] $manager_endpoint_prefix      = $wazuh::params_agent::manager_endpoint_prefix,
  Optional[Enum['full', 'certificate', 'none', 'system']] $ssl_verification_mode = $wazuh::params_agent::ssl_verification_mode,
  Hash[String[1], Wazuh::Office365] $office365 = {},
  Hash[String[1], Wazuh::MS_Graph] $ms_graph = {},
) inherits wazuh::params_agent {
  # 4.14 and 5.x agents need different configuration and enrollment.
  $is_v5 = versioncmp($agent_package_version, '5.0.0') >= 0

  if $is_v5 {
    $_manager_host = pick_default($wazuh_reporting_endpoint, $wazuh_register_endpoint)
    if $_manager_host == '' {
      fail('wazuh::agent: a 5.x agent needs $wazuh_reporting_endpoint (or $wazuh_register_endpoint)')
    }
    $_prefix = $manager_endpoint_prefix ? {
      undef   => '',
      default => "/${manager_endpoint_prefix}",
    }
    $manager_endpoint = "${_manager_host}:${manager_https_port}${_prefix}"

    # 5.x reads the enrollment password only from an explicitly configured
    # path: the package deletes the default etc/authd.pass.
    $_enrollment_password = pick_default($wazuh_enrollment_auth_pass, $agent_auth_password)
    $enrollment_pass_path = $_enrollment_password ? {
      ''      => undef,
      default => $wazuh::params_agent::enrollment_password_file,
    }
    $enrollment_agent_name = pick_default($wazuh_enrollment_agent_name, $agent_name)
    $enrollment_groups = pick_default($wazuh_enrollment_groups, $agent_group)

    unless $ossec_labels.empty {
      warning('wazuh::agent: agent labels were removed in Wazuh 5.0 and are not written')
    }
  } else {
    $manager_endpoint = undef
    $_enrollment_password = undef
    $enrollment_pass_path = undef
    $enrollment_agent_name = undef
    $enrollment_groups = undef
  }
  $calculated_config_profile = wazuh::agent_config_profile(
    $facts.dig('os', 'name'),
    $facts.dig('os', 'release', 'full'),
    $facts.dig('os', 'release', 'major'),
  )

  $ossec_config_profile = $facts.dig('os', 'name') ? {
    'Ubuntu' => pick_default($ossec_config_ubuntu_profiles, $calculated_config_profile),
    'CentOS' => pick_default($ossec_config_centos_profiles, $calculated_config_profile),
    default  => $calculated_config_profile,
  }

  if (( $ossec_syscheck_whodata_directories_1 == 'yes' ) or ( $ossec_syscheck_whodata_directories_2 == 'yes' )) {
    class { 'wazuh::audit':
      audit_manage_rules      => $audit_manage_rules,
      audit_backlog_wait_time => $audit_backlog_wait_time,
      audit_buffer_bytes      => $audit_buffer_bytes,
      audit_rules             => $audit_rules,
    }
  }

  if $manage_client_keys == 'yes' {
    if $wazuh_register_endpoint == undef {
      fail('The $wazuh_register_endpoint parameter is needed in order to register the Agent.')
    }
  }

  # Package installation. Wazuh 5.x packages carry no revision suffix,
  # 4.x packages default to revision "1".
  $_agent_revision = $is_v5 ? {
    true    => $agent_package_revision,
    default => pick($agent_package_revision, '1'),
  }
  $agent_version = wazuh::package_version($agent_package_version, $_agent_revision)
  if $facts['os']['family'] == 'Debian' {
    apt::pin { 'wazuh-agent':
      packages => $agent_package_name,
      priority => 1001,
      version  => $agent_version,
      notify   => Class['apt::update'],
    }
  }
  case $facts['kernel'] {
    'Linux': {
      package { $agent_package_name:
        ensure => $agent_version, # lint:ignore:security_package_pinned_version
      }
      # todo pin package
    }
    'windows': {
      # file { $download_path:
      #   ensure => directory,
      # }

      # -> file { 'wazuh-agent':
      #   path               => "${download_path}\\wazuh-agent-${agent_package_version}-${agent_package_revision}.msi",
      #   group              => 'Administrators',
      #   mode               => '0774',
      #   source             => "${agent_msi_download_location}/wazuh-agent-${agent_package_version}-${agent_package_revision}.msi",
      #   source_permissions => ignore
      # }

      # We do this with chocolatey. Choco hmmm :)
      package { $agent_package_name:
        ensure   => $agent_package_version,
        provider => 'chocolatey',
        # install_options => [
        #   "--params=\"'/Manager:${wazuh_reporting_endpoint} /Protocol:${ossec_protocol} /AgentName:${trusted['hostname']}'"
        # ],
      }
    }
    default: { fail('OS not supported') }
  }

  case $facts['kernel'] {
    'Linux': {
      ## ossec.conf generation concats
      case $facts['os']['name'] {
        'RedHat', 'OracleLinux', 'Suse':{
          $apply_template_os = 'rhel'
          if ( $facts['os']['release']['full'] =~ /^9.*/ ) {
            $rhel_version = '9'
          } elsif ( $facts['os']['release']['full'] =~ /^8.*/ ) {
            $rhel_version = '8'
          } elsif ( $facts['os']['release']['full'] =~ /^7.*/ ) {
            $rhel_version = '7'
          } elsif ( $facts['os']['release']['full'] =~ /^6.*/ ) {
            $rhel_version = '6'
          } elsif ( $facts['os']['release']['full'] =~ /^5.*/ ) {
            $rhel_version = '5'
          } else {
            fail('This ossec module has not been tested on your distribution')
          }
        } 'Debian', 'debian', 'Ubuntu', 'ubuntu':{
          $apply_template_os = 'debian'
          if ( $facts['os']['distro']['codename'] == 'wheezy') or ($facts['os']['distro']['codename'] == 'jessie') {
            $debian_additional_templates = 'yes'
          }
        } 'Amazon':{
          $apply_template_os = 'amazon'
        } 'CentOS','Centos','centos','AlmaLinux','Rocky':{
          $apply_template_os = 'centos'
        } 'SLES':{
          $apply_template_os = 'suse'
        } 'Rocky':{
          $apply_template_os = 'rhel'
          if ( $facts['os']['release']['full'] =~ /^10.*/ ) {
            $rhel_version = '10'
          }
          elsif ( $facts['os']['release']['full'] =~ /^9.*/ ) {
            $rhel_version = '9'
          }
          elsif ( $facts['os']['release']['full'] =~ /^8.*/ ) {
            $rhel_version = '8'
          }
        }
        default: { fail('OS not supported') }
      }
    } 'windows': {
      $apply_template_os = 'windows'
    }
    default: { fail('OS not supported') }
  }

  concat { 'agent_ossec.conf':
    path    => $wazuh::params_agent::config_file,
    owner   => $wazuh::params_agent::config_owner,
    group   => $wazuh::params_agent::config_group,
    mode    => $wazuh::params_agent::config_mode,
    before  => Service[$agent_service_name],
    require => Package[$agent_package_name],
    notify  => Service[$agent_service_name],
  }

  # SCA settings of this host: amazon, rhel, else (any other Linux) or windows.
  $_sca_profile = $facts['kernel'] ? {
    'windows' => 'windows',
    default   => $apply_template_os ? {
      'amazon' => 'amazon',
      'rhel'   => 'rhel',
      default  => 'else',
    },
  }
  $_sca_settings = {
    'amazon'  => {
      enabled => $sca_amazon_enabled, scan_on_start => $sca_amazon_scan_on_start, interval => $sca_amazon_interval,
      skip_nfs => $sca_amazon_skip_nfs, policies => $sca_amazon_policies,
    },
    'rhel'    => {
      enabled => $sca_rhel_enabled, scan_on_start => $sca_rhel_scan_on_start, interval => $sca_rhel_interval,
      skip_nfs => $sca_rhel_skip_nfs, policies => $sca_rhel_policies,
    },
    'else'    => {
      enabled => $sca_else_enabled, scan_on_start => $sca_else_scan_on_start, interval => $sca_else_interval,
      skip_nfs => $sca_else_skip_nfs, policies => $sca_else_policies,
    },
    'windows' => {
      enabled => $sca_windows_enabled, scan_on_start => $sca_windows_scan_on_start, interval => $sca_windows_interval,
      skip_nfs => $sca_windows_skip_nfs, policies => $sca_windows_policies,
    },
  }[$_sca_profile]

  # 5.x falls back to the agent name and group, 4.x writes the raw settings.
  $_enrollment_agent_name = $is_v5 ? {
    true    => $enrollment_agent_name,
    default => $wazuh_enrollment_agent_name,
  }
  $_enrollment_groups = $is_v5 ? {
    true    => $enrollment_groups,
    default => $wazuh_enrollment_groups,
  }

  concat::fragment {
    'ossec.conf_header':
      target  => 'agent_ossec.conf',
      order   => '00',
      before  => Service[$agent_service_name],
      content => "<ossec_config>\n";
    'ossec.conf_agent':
      target  => 'agent_ossec.conf',
      order   => 10,
      before  => Service[$agent_service_name],
      content => epp($ossec_conf_template, {
        is_v5                           => $is_v5,
        manager_endpoint                => $manager_endpoint,
        ssl_verification_mode           => $ssl_verification_mode,
        enrollment_agent_name           => $_enrollment_agent_name,
        enrollment_groups               => $_enrollment_groups,
        enrollment_pass_path            => $enrollment_pass_path,
        reporting_endpoint              => $wazuh_reporting_endpoint,
        protocol                        => $ossec_protocol,
        port                            => $ossec_port,
        crypto_method                   => $ossec_crypto_method,
        enrollment_enabled              => $wazuh_enrollment_enabled,
        enrollment_manager_address      => $wazuh_enrollment_manager_address,
        enrollment_port                 => $wazuh_enrollment_port,
        enrollment_ssl_cipher           => $wazuh_enrollment_ssl_cipher,
        enrollment_server_ca_path       => $wazuh_enrollment_server_ca_path,
        enrollment_agent_cert_path      => $wazuh_enrollment_agent_cert_path,
        enrollment_agent_key_path       => $wazuh_enrollment_agent_key_path,
        enrollment_auth_pass_path       => $wazuh_enrollment_auth_pass_path,
        enrollment_auto_method          => $wazuh_enrollment_auto_method,
        client_buffer_disabled          => $client_buffer_disabled,
        client_buffer_queue_size        => $client_buffer_queue_size,
        client_buffer_events_per_second => $client_buffer_events_per_second,
        max_retries                     => $wazuh_max_retries,
        retry_interval                  => $wazuh_retry_interval,
        config_profile                  => $ossec_config_profile,
        notify_time                     => $ossec_notify_time,
        time_reconnect                  => $ossec_time_reconnect,
        auto_restart                    => $ossec_auto_restart,
        enrollment_agent_address        => $wazuh_enrollment_agent_address,
        delay_after_enrollment          => $wazuh_delay_after_enrollment,
        enrollment_use_source_ip        => $wazuh_enrollment_use_source_ip,
        log_format                      => $logging_log_format,
      });
  }

  if ($configure_rootcheck == true) {
    concat::fragment {
      'ossec.conf_rootcheck':
        target  => 'agent_ossec.conf',
        order   => 15,
        before  => Service[$agent_service_name],
        content => epp($ossec_rootcheck_template, {
          kernel             => $facts['kernel'],
          is_v5              => $is_v5,
          disabled           => $ossec_rootcheck_disabled,
          check_files        => $ossec_rootcheck_check_files,
          check_trojans      => $ossec_rootcheck_check_trojans,
          check_dev          => $ossec_rootcheck_check_dev,
          check_sys          => $ossec_rootcheck_check_sys,
          check_pids         => $ossec_rootcheck_check_pids,
          check_ports        => $ossec_rootcheck_check_ports,
          check_if           => $ossec_rootcheck_check_if,
          frequency          => $ossec_rootcheck_frequency,
          ignore_list        => $ossec_rootcheck_ignore_list,
          ignore_sregex_list => $ossec_rootcheck_ignore_sregex_list,
          rootkit_files      => $ossec_rootcheck_rootkit_files,
          rootkit_trojans    => $ossec_rootcheck_rootkit_trojans,
          system_audit       => $ossec_rootcheck_system_audit,
          skip_nfs           => $ossec_rootcheck_skip_nfs,
          windows_disabled   => $ossec_rootcheck_windows_disabled,
          windows_apps       => $ossec_rootcheck_windows_windows_apps,
          windows_malware    => $ossec_rootcheck_windows_windows_malware,
        });
    }
  }
  if ($configure_wodle_openscap == true) and !$is_v5 {
    concat::fragment {
      'ossec.conf_openscap':
        target  => 'agent_ossec.conf',
        order   => 16,
        before  => Service[$agent_service_name],
        content => epp($ossec_wodle_openscap_template, {
          disabled      => $wodle_openscap_disabled,
          timeout       => $wodle_openscap_timeout,
          interval      => $wodle_openscap_interval,
          scan_on_start => $wodle_openscap_scan_on_start,
          content       => getvar('wazuh::params_agent::wodle_openscap_content'),
        });
    }
  }
  if ($configure_wodle_cis_cat == true) and !$is_v5 {
    concat::fragment {
      'ossec.conf_cis_cat':
        target  => 'agent_ossec.conf',
        order   => 17,
        before  => Service[$agent_service_name],
        content => epp($ossec_wodle_cis_cat_template, {
          disabled      => $wodle_ciscat_disabled,
          timeout       => $wodle_ciscat_timeout,
          interval      => $wodle_ciscat_interval,
          scan_on_start => $wodle_ciscat_scan_on_start,
          java_path     => $wodle_ciscat_java_path,
          ciscat_path   => $wodle_ciscat_ciscat_path,
        });
    }
  }
  if ($configure_wodle_osquery == true) and !$is_v5 {
    concat::fragment {
      'ossec.conf_osquery':
        target  => 'agent_ossec.conf',
        order   => 18,
        before  => Service[$agent_service_name],
        content => epp($ossec_wodle_osquery_template, {
          disabled    => $wodle_osquery_disabled,
          run_daemon  => $wodle_osquery_run_daemon,
          bin_path    => $wodle_osquery_bin_path,
          log_path    => $wodle_osquery_log_path,
          config_path => $wodle_osquery_config_path,
          add_labels  => $wodle_osquery_add_labels,
        });
    }
  }
  if ($configure_wodle_syscollector == true) {
    concat::fragment {
      'ossec.conf_syscollector':
        target  => 'agent_ossec.conf',
        order   => 19,
        before  => Service[$agent_service_name],
        content => epp($ossec_wodle_syscollector_template, {
          disabled      => $wodle_syscollector_disabled,
          interval      => $wodle_syscollector_interval,
          scan_on_start => $wodle_syscollector_scan_on_start,
          hardware      => $wodle_syscollector_hardware,
          os            => $wodle_syscollector_os,
          network       => $wodle_syscollector_network,
          packages      => $wodle_syscollector_packages,
          ports         => $wodle_syscollector_ports,
          processes     => $wodle_syscollector_processes,
          hotfixes      => $wodle_syscollector_hotfixes,
        });
    }
  }
  if ($configure_wodle_docker_listener == true) {
    concat::fragment {
      'ossec.conf_docker_listener':
        target  => 'agent_ossec.conf',
        order   => 20,
        before  => Service[$agent_service_name],
        content => epp($ossec_wodle_docker_listener_template, {
          disabled => $wodle_docker_listener_disabled,
        });
    }
  }
  if ($configure_sca == true) {
    concat::fragment {
      'ossec.conf_sca':
        target  => 'agent_ossec.conf',
        order   => 25,
        before  => Service[$agent_service_name],
        content => epp($ossec_sca_template, {
          kernel                      => $facts['kernel'],
          is_v5                       => $is_v5,
          settings                    => $_sca_settings,
          debian_additional_templates => $apply_template_os == 'debian' and $facts.dig('os', 'distro', 'codename') in ['wheezy', 'jessie'],
        });
    }
  }
  if ($configure_syscheck == true) {
    concat::fragment {
      'ossec.conf_syscheck':
        target  => 'agent_ossec.conf',
        order   => 30,
        before  => Service[$agent_service_name],
        content => epp($ossec_syscheck_template, {
          kernel                       => $facts['kernel'],
          is_v5                        => $is_v5,
          disabled                     => $ossec_syscheck_disabled,
          frequency                    => $ossec_syscheck_frequency,
          scan_on_start                => $ossec_syscheck_scan_on_start,
          auto_ignore                  => $ossec_syscheck_auto_ignore,
          process_priority             => $ossec_syscheck_process_priority,
          synchronization_enabled      => $ossec_syscheck_synchronization_enabled,
          synchronization_interval     => $ossec_syscheck_synchronization_interval,
          synchronization_max_interval => $ossec_syscheck_synchronization_max_interval,
          synchronization_max_eps      => $ossec_syscheck_synchronization_max_eps,
          windows_audit_interval       => $ossec_syscheck_windows_audit_interval,
          directories_1                => $ossec_syscheck_directories_1,
          whodata_directories_1        => $ossec_syscheck_whodata_directories_1,
          realtime_directories_1       => $ossec_syscheck_realtime_directories_1,
          report_changes_directories_1 => $ossec_syscheck_report_changes_directories_1,
          directories_2                => $ossec_syscheck_directories_2,
          whodata_directories_2        => $ossec_syscheck_whodata_directories_2,
          realtime_directories_2       => $ossec_syscheck_realtime_directories_2,
          report_changes_directories_2 => $ossec_syscheck_report_changes_directories_2,
          ignore_list                  => $ossec_syscheck_ignore_list,
          ignore_type_1                => $ossec_syscheck_ignore_type_1,
          ignore_type_2                => $ossec_syscheck_ignore_type_2,
          nodiff                       => $ossec_syscheck_nodiff,
          skip_nfs                     => $ossec_syscheck_skip_nfs,
        });
    }
  }
  if ($configure_localfile == true) {
    concat::fragment {
      'ossec.conf_localfile':
        target  => 'agent_ossec.conf',
        order   => 35,
        before  => Service[$agent_service_name],
        content => epp($ossec_localfile_template, {
          kernel      => $facts['kernel'],
          local_files => $ossec_local_files,
        });
    }
  }
  if !$is_v5 and !$ossec_active_response_allowlist.empty {
    fail('wazuh::agent: ossec_active_response_allowlist needs a 5.x agent (4.x uses white_list on the manager)')
  }

  if ($configure_active_response == true) {
    wazuh::activeresponse { 'active-response configuration':
      active_response_disabled           => $ossec_active_response_disabled,
      active_response_linux_ca_store     => $ossec_active_response_linux_ca_store,
      active_response_ca_verification    => $ossec_active_response_ca_verification,
      active_response_repeated_offenders => $ossec_active_response_repeated_offenders,
      active_response_allowlist          => $ossec_active_response_allowlist,
      order_arg                          => 40,
      before_arg                         => Service[$agent_service_name],
      target_arg                         => 'agent_ossec.conf',
      content_arg                        => $ossec_active_response_template,
    }
  }

  unless $ossec_labels.empty or $is_v5 {
    concat::fragment {
      'ossec.conf_labels':
        target  => 'agent_ossec.conf',
        order   => 45,
        before  => Service[$agent_service_name],
        content => epp($ossec_labels_template, { labels => $ossec_labels }),
    }
  }

  $office365.each |$id, $cfg| {
    concat::fragment { "ossec.conf_office365_${id}":
      target  => 'agent_ossec.conf',
      order   => 50,
      before  => Service[$agent_service_name],
      # The block holds the client secret.
      content => Sensitive(epp("${module_name}/fragments/_office365.epp", $cfg)),
    }
  }

  $ms_graph.each |$id, $cfg| {
    concat::fragment { "ossec.conf_ms_graph_${id}":
      target  => 'agent_ossec.conf',
      order   => 50,
      before  => Service[$agent_service_name],
      # The block holds the client secret.
      content => Sensitive(epp("${module_name}/fragments/_ms_graph.epp", $cfg)),
    }
  }

  concat::fragment {
    'ossec.conf_footer':
      target  => 'agent_ossec.conf',
      order   => 99,
      before  => Service[$agent_service_name],
      content => '</ossec_config>';
  }

  # Agent registration and service setup
  if ($manage_client_keys == 'yes') {
    if $agent_name {
      $agent_auth_option_name = "-A \"${agent_name}\""
    } else {
      $agent_auth_option_name = ''
    }

    if $agent_group {
      $agent_auth_option_group = "-G \"${agent_group}\""
    } else {
      $agent_auth_option_group = ''
    }

    if $agent_auth_password {
      $agent_auth_option_password = "-P \"${agent_auth_password}\""
    } else {
      $agent_auth_option_password = ''
    }

    if $agent_address {
      $agent_auth_option_address = "-I \"${agent_address}\""
    } else {
      $agent_auth_option_address = ''
    }

    $ensure_key_file = $clean_registration ? {
      true    => absent,
      default => undef,
    }

    case $facts['kernel'] {
      'Linux': {
        file { $wazuh::params_agent::keys_file:
          ensure => $ensure_key_file,
          owner  => $wazuh::params_agent::keys_owner,
          group  => $wazuh::params_agent::keys_group,
          mode   => $wazuh::params_agent::keys_mode,
        }

        $agent_auth_executable = '/var/ossec/bin/agent-auth'
        $agent_auth_base_command = "${agent_auth_executable} -m ${wazuh_register_endpoint} -p ${ossec_auth_port}"

        # https://documentation.wazuh.com/4.0/user-manual/registering/manager-verification/manager-verification-registration.html
        if $wazuh_manager_root_ca_pem != undef {
          file { '/var/ossec/etc/rootCA.pem':
            owner   => $wazuh::params_agent::keys_owner,
            group   => $wazuh::params_agent::keys_group,
            mode    => $wazuh::params_agent::keys_mode,
            content => $wazuh_manager_root_ca_pem,
            require => Package[$agent_package_name],
          }
          $agent_auth_option_manager = '-v /var/ossec/etc/rootCA.pem'
        } elsif $wazuh_manager_root_ca_pem_path != undef {
          $agent_auth_option_manager = "-v ${wazuh_manager_root_ca_pem_path}"
        } else {
          $agent_auth_option_manager = ''  # Avoid errors when compounding final command
        }

        # https://documentation.wazuh.com/4.0/user-manual/registering/manager-verification/agent-verification-registration.html
        if ($wazuh_agent_cert != undef) and ($wazuh_agent_key != undef) {
          file { '/var/ossec/etc/sslagent.cert':
            owner   => $wazuh::params_agent::keys_owner,
            group   => $wazuh::params_agent::keys_group,
            mode    => $wazuh::params_agent::keys_mode,
            content => $wazuh_agent_cert,
            require => Package[$agent_package_name],
          }
          file { '/var/ossec/etc/sslagent.key':
            owner   => $wazuh::params_agent::keys_owner,
            group   => $wazuh::params_agent::keys_group,
            mode    => $wazuh::params_agent::keys_mode,
            content => $wazuh_agent_key,
            require => Package[$agent_package_name],
          }

          $agent_auth_option_agent = '-x /var/ossec/etc/sslagent.cert -k /var/ossec/etc/sslagent.key'
        } elsif ($wazuh_agent_cert_path != undef) and ($wazuh_agent_key_path != undef) {
          $agent_auth_option_agent = "-x ${wazuh_agent_cert_path} -k ${wazuh_agent_key_path}"
        } else {
          $agent_auth_option_agent = ''
        }

        $agent_auth_command = "${agent_auth_base_command} ${agent_auth_option_name} ${agent_auth_option_group} \
          ${agent_auth_option_manager}  ${agent_auth_option_agent} ${agent_auth_option_password} ${agent_auth_option_address}"

        unless $clean_registration or $is_v5 {
          exec { 'agent-auth-linux':
            path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
            command => $agent_auth_command,
            unless  => "egrep -q '.' ${wazuh::params_agent::keys_file}",
            require => Concat['agent_ossec.conf'],
            before  => Service[$agent_service_name],
            notify  => Service[$agent_service_name],
          }
        }

        service { $agent_service_name:
          ensure    => $agent_service_ensure,
          enable    => true,
          hasstatus => $wazuh::params_agent::service_has_status,
          pattern   => $wazuh::params_agent::agent_service_name,
          provider  => $wazuh::params_agent::ossec_service_provider,
          require   => Package[$agent_package_name],
        }
      }
      'windows': {
        $agent_auth_executable = "'C:\\Program Files (x86)\\ossec-agent\\agent-auth.exe'"
        $agent_auth_base_command = "& ${agent_auth_executable} -m \"${wazuh_register_endpoint}\" -p ${ossec_auth_port}"

        # TODO: Implement the support for Manager verification using SSL
        # TODO: Implement the support for Agent verification using SSL

        $agent_auth_command = "${agent_auth_base_command} ${agent_auth_option_name} ${agent_auth_option_group} \
          ${agent_auth_option_password}"

        if $is_v5 {
          # 5.x enrollment is handled below.
        } elsif !$clean_registration {
          exec { 'agent-auth-windows':
            command  => $agent_auth_command,
            provider => 'powershell',
            onlyif   => "if ((Get-Item '${$wazuh::params_agent::keys_file}').length -gt 0kb) {exit 1}",
            require  => Concat['agent_ossec.conf'],
            before   => Service[$agent_service_name],
            notify   => Service[$agent_service_name],
          }
        } else {
          file { $wazuh::params_agent::keys_file:
            ensure => $ensure_key_file,
          }
        }

        service { $agent_service_name:
          ensure    => $agent_service_ensure,
          enable    => true,
          hasstatus => $wazuh::params_agent::service_has_status,
          pattern   => $wazuh::params_agent::agent_service_name,
          provider  => $wazuh::params_agent::ossec_service_provider,
          require   => Package[$agent_package_name],
        }
      }
      default: { fail('OS not supported') }
    }
  } else {
    service { $agent_service_name:
      ensure    => stopped,
      enable    => false,
      hasstatus => $wazuh::params_agent::service_has_status,
      pattern   => $agent_service_name,
      provider  => $wazuh::params_agent::ossec_service_provider,
      require   => Package[$agent_package_name],
    }
  }

  # SELinux
  # Requires selinux module specified in metadata.json
  if ($facts['os']['family'] == 'RedHat' and $selinux == true) {
    selinux::module { 'ossec-logrotate':
      ensure    => 'present',
      source_te => 'puppet:///modules/wazuh/ossec-logrotate.te',
    }
  }

  # Manage firewall
  if $manage_firewall {
    include firewall
    firewall { '1514 wazuh-agent':
      dport  => $is_v5 ? { true => $manager_https_port, default => $ossec_port },
      proto  => $ossec_protocol,
      action => 'accept',
      state  => [
        'NEW',
        'RELATED',
        'ESTABLISHED',
      ],
    }
  }

  if $wazuh_enrollment_auth_pass and !$is_v5 {
    file { $wazuh::params_agent::authd_pass_file:
      owner   => 'root',
      group   => 'wazuh',
      mode    => '0640',
      content => $wazuh_enrollment_auth_pass,
      require => Package[$wazuh::params_agent::agent_package_name],
    }
  }

  if $is_v5 {
    # Trust anchor: the agent verifies the manager against it. Written once:
    # the agent replaces the file itself when the manager rotates its CA.
    if $manager_ca != undef {
      if $facts['kernel'] == 'Linux' {
        file { $wazuh::params_agent::certs_dir:
          ensure  => directory,
          owner   => 'root',
          group   => 'wazuh',
          mode    => '1770',
          require => Package[$agent_package_name],
        }
        $_ca_attrs = { 'owner' => 'wazuh', 'group' => 'wazuh', 'mode' => '0640' }
      } else {
        file { $wazuh::params_agent::certs_dir:
          ensure  => directory,
          require => Package[$agent_package_name],
        }
        $_ca_attrs = {}
      }
      file { "${wazuh::params_agent::certs_dir}/root-ca.pem":
        ensure  => file,
        content => $manager_ca,
        replace => false,
        notify  => Service[$agent_service_name],
        *       => $_ca_attrs,
      }
    }

    if $manage_client_keys == 'yes' and !$clean_registration {
      if $enrollment_token != undef {
        # One enrollment with a token, while the agent has no key. The agent
        # must not run meanwhile (wazuh-agent-auth refuses), which holds on a
        # new install: the 5.x package does not start the agent.
        file { $wazuh::params_agent::enrollment_token_file:
          ensure    => file,
          owner     => $facts['kernel'] ? { 'Linux' => 'root', default => undef },
          group     => $facts['kernel'] ? { 'Linux' => 'root', default => undef },
          mode      => $facts['kernel'] ? { 'Linux' => '0600', default => undef },
          content   => Sensitive($enrollment_token ? { Sensitive => $enrollment_token.unwrap, default => $enrollment_token }),
          show_diff => false,
          require   => Package[$agent_package_name],
        }
        if $facts['kernel'] == 'Linux' {
          exec { 'wazuh-agent-auth enrollment token':
            path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
            command => "${wazuh::params_agent::agent_auth_v5} --token-file ${wazuh::params_agent::enrollment_token_file}",
            unless  => "grep -q . ${wazuh::params_agent::keys_file}",
            require => [Concat['agent_ossec.conf'], File[$wazuh::params_agent::enrollment_token_file]],
            before  => Service[$agent_service_name],
            notify  => Service[$agent_service_name],
          }
        } else {
          exec { 'wazuh-agent-auth enrollment token':
            command  => "& '${wazuh::params_agent::agent_auth_v5}' --token-file '${wazuh::params_agent::enrollment_token_file}'",
            provider => 'powershell',
            onlyif   => "if ((Test-Path '${wazuh::params_agent::keys_file}') -and ((Get-Item '${wazuh::params_agent::keys_file}').length -gt 0kb)) {exit 1}",
            require  => [Concat['agent_ossec.conf'], File[$wazuh::params_agent::enrollment_token_file]],
            before   => Service[$agent_service_name],
            notify   => Service[$agent_service_name],
          }
        }
      } elsif $enrollment_pass_path != undef {
        # The agent enrolls by itself on start with this password
        # (<enrollment><authorization_pass_path>).
        file { $enrollment_pass_path:
          ensure    => file,
          owner     => $facts['kernel'] ? { 'Linux' => 'root', default => undef },
          group     => $facts['kernel'] ? { 'Linux' => 'wazuh', default => undef },
          mode      => $facts['kernel'] ? { 'Linux' => '0640', default => undef },
          content   => Sensitive(String($_enrollment_password ? { Sensitive => $_enrollment_password.unwrap, default => $_enrollment_password })),
          show_diff => false,
          require   => Package[$agent_package_name],
          before    => Service[$agent_service_name],
        }
      }
    }
  }
}
