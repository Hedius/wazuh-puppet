# Copyright (C) 2015, Wazuh Inc.
# @summary Installs and configures a Wazuh 5.0 manager node.
#
# Wazuh 5.0 cannot be upgraded in place from 4.x: the package refuses to install
# over a 4.x manager. Remove 4.x first (see docs/migration-4x-to-5x.md).
#
# What the package does by itself, and this class leaves alone:
# * It mints the manager CA in `/etc/wazuh-manager/ca` and issues `remoted.pem`
#   (agents) and `apid.pem` (Server API) at installation only.
# * It generates the Server API passwords of `wazuh` and `wazuh-internal-client`
#   and publishes them in `/etc/wazuh-manager/export/credentials.env`.
# * On a host that also runs the indexer it imports the indexer CA and the
#   password of the indexer user `wazuh-manager` from `/etc/wazuh-indexer/export/`.
#   Declare wazuh::indexer (and run wazuh::securityadmin) before this class.
#
# What this class manages:
# * `/etc/wazuh-manager/local.env`, before the package, when SANs or
#   passwords are given (read once, at installation).
# * `/etc/wazuh-manager/wazuh-manager.conf`, rendered whole from the parameters
#   below plus `config`, and validated with `wazuh-manager-conf` before it is written.
# * Optional: `authd.pass`, single keys of `api.yaml` and of the internal
#   options file, and the `default` group's `agent.conf`.
#
# @param version
#   Wazuh version to install.
# @param revision
#   Optional package revision (see wazuh::package_version).
# @param package
#   Package name.
# @param service
#   Service name.
# @param remoted_cert_sans
#   SANs of the agent listener certificate (`remoted.pem`), for example
#   `['IP:10.0.0.5', 'DNS:wazuh.example.com']`. Replaces the addresses the package
#   discovers, so list those too. Read at installation only.
# @param apid_cert_sans
#   SANs of the Server API certificate. Read at installation only.
# @param api_password
#   Optional seed for the Server API user `wazuh`. Generated when unset.
# @param wui_password
#   Optional seed for the Server API user `wazuh-internal-client`. Generated when unset.
# @param indexer_password
#   Password of the indexer user `wazuh-manager`. Only for a remote indexer: on an
#   all-in-one host the package takes it from the indexer's export.
# @param cluster_key
#   32 letters or digits shared by every node of the cluster. Required.
# @param cluster_name
#   Cluster name.
# @param cluster_node_name
#   Name of this node.
# @param cluster_node_type
#   `master` or `worker`.
# @param cluster_port
#   Cluster port.
# @param cluster_bind_addr
#   Address the master listens on for workers.
# @param cluster_nodes
#   Master node address(es).
# @param agents_disconnection_time
#   Time without keep-alives after which an agent is disconnected.
# @param log_format
#   Formats of the manager's own log.
# @param remote_https_port
#   Port of the HTTPS agent listener (5.x agents).
# @param remote_https_bind_addr
#   Bind address of the HTTPS agent listener.
# @param remote_https_global_prefix
#   URL prefix of the HTTPS agent listener.
# @param remote_legacy_enabled
#   Start the legacy listener for 4.x agents (1514). Also turns legacy
#   enrollment (1515) on and off unless auth_legacy_enrollment is set.
# @param remote_legacy_port
#   Port of the legacy listener.
# @param remote_legacy_protocol
#   Protocols of the legacy listener.
# @param remote_legacy_local_ip
#   Optional bind address of the legacy listener.
# @param auth_disabled
#   Do not start authd.
# @param auth_port
#   Legacy enrollment port (4.x agents).
# @param auth_use_password
#   Require the enrollment password.
# @param auth_purge
#   Purge removed agents from the key store.
# @param auth_use_source_ip
#   Register agents with their source IP.
# @param auth_legacy_enrollment
#   Accept enrollment on the legacy port. Undef follows remote_legacy_enabled.
# @param authd_password
#   Enrollment password written to `/etc/wazuh-manager/authd.pass` (16 bytes or more).
#   Undef leaves the file to authd, which generates one.
# @param vulnerability_detection_enabled
#   Run the vulnerability scanner.
# @param vulnerability_detection_feed_update_interval
#   Time between CTI feed updates.
# @param indexer_hosts
#   Indexer URLs.
# @param indexer_ssl_certificate_authorities
#   CA bundles for the indexer connection (directly in /etc/wazuh-manager/certs).
# @param indexer_ssl_certificate
#   Optional client certificate for the indexer.
# @param indexer_ssl_key
#   Optional client key for the indexer.
# @param config
#   Deep-merged over the configuration built from the parameters above, for any
#   other option of the manager schema. Booleans become yes/no, `hosts`, `nodes` and
#   `certificate_authorities` lists become child elements, other lists are comma-separated.
# @param api_settings
#   Top-level keys of `/var/wazuh-manager/api/configuration/api.yaml` to set, one
#   line each (`key: <JSON>`). The default keeps the Server API on the loopback,
#   as the all-in-one guide does. Set to `{}` to leave the file as the package wrote it.
# @param internal_options
#   Keys to set in `wazuh-manager-internal-options.conf`, one line each.
# @param shared_agent_conf
#   Optional content of the `default` group's `agent.conf`. Undef leaves the file
#   to the manager, the dashboard and the migration tool.
# @param manage_firewall
#   Opens the agent, enrollment and cluster ports with puppetlabs-firewall.
class wazuh::manager (
  Wazuh::Clusterkey $cluster_key,

  String[1] $version = '5.0.0',
  Optional[Variant[String[1], Integer]] $revision = undef,
  String[1] $package = 'wazuh-manager',
  String[1] $service = 'wazuh-manager',

  Array[String[1]] $remoted_cert_sans = [],
  Array[String[1]] $apid_cert_sans = [],
  Optional[Wazuh::Secret] $api_password = undef,
  Optional[Wazuh::Secret] $wui_password = undef,
  Optional[Wazuh::Secret] $indexer_password = undef,

  String[1] $cluster_name = 'wazuh',
  String[1] $cluster_node_name = 'node01',
  Enum['master', 'worker'] $cluster_node_type = 'master',
  Stdlib::Port $cluster_port = 1516,
  String[1] $cluster_bind_addr = '127.0.0.1',
  Array[String[1], 1] $cluster_nodes = ['127.0.0.1'],

  Variant[Integer[1], String[1]] $agents_disconnection_time = '15m',
  Array[Enum['plain', 'json'], 1, 2] $log_format = ['plain'],

  Stdlib::Port $remote_https_port = 1517,
  Stdlib::IP::Address::Nosubnet $remote_https_bind_addr = '0.0.0.0',
  String[1] $remote_https_global_prefix = '/wazuh-manager/',
  Boolean $remote_legacy_enabled = true,
  Stdlib::Port $remote_legacy_port = 1514,
  Array[Enum['tcp', 'udp'], 1, 2] $remote_legacy_protocol = ['tcp'],
  Optional[Stdlib::IP::Address::Nosubnet] $remote_legacy_local_ip = undef,

  Boolean $auth_disabled = false,
  Stdlib::Port $auth_port = 1515,
  Boolean $auth_use_password = true,
  Boolean $auth_purge = true,
  Boolean $auth_use_source_ip = false,
  Optional[Boolean] $auth_legacy_enrollment = undef,
  Optional[Wazuh::Secret] $authd_password = undef,

  Boolean $vulnerability_detection_enabled = true,
  Variant[Integer[1], String[1]] $vulnerability_detection_feed_update_interval = '60m',

  Array[String[1], 1] $indexer_hosts = ['https://127.0.0.1:9200'],
  Array[Stdlib::Absolutepath] $indexer_ssl_certificate_authorities = ['/etc/wazuh-manager/certs/indexer-ca.pem'],
  Optional[Stdlib::Absolutepath] $indexer_ssl_certificate = undef,
  Optional[Stdlib::Absolutepath] $indexer_ssl_key = undef,

  Hash $config = {},
  Hash[String[1], Data] $api_settings = { 'host' => ['127.0.0.1', '::1'] },
  Hash[String[1], Scalar] $internal_options = {},
  Optional[String] $shared_agent_conf = undef,
  Boolean $manage_firewall = false,
) {
  if $facts['kernel'] != 'Linux' {
    fail('The Wazuh manager runs on Linux only')
  }

  $home = '/var/wazuh-manager'
  $config_dir = '/etc/wazuh-manager'
  $config_file = "${config_dir}/wazuh-manager.conf"
  $version_install = wazuh::package_version($version, $revision)

  # Values the package reads before it generates anything.
  $env = wazuh::env_file({
      'WAZUH_MANAGER_REMOTED_CERT_SANS' => $remoted_cert_sans.empty ? { true => undef, default => $remoted_cert_sans.join(',') },
      'WAZUH_MANAGER_APID_CERT_SANS'    => $apid_cert_sans.empty ? { true => undef, default => $apid_cert_sans.join(',') },
      'WAZUH_MANAGER_API_PASSWORD'      => $api_password.then |$p| { wazuh::assert_password('api_password', $p) },
      'WAZUH_MANAGER_WUI_PASSWORD'      => $wui_password.then |$p| { wazuh::assert_password('wui_password', $p) },
      'WAZUH_INDEXER_MANAGER_PASSWORD'  => $indexer_password.then |$p| { wazuh::assert_password('indexer_password', $p) },
  })

  unless $env.empty {
    # The package owns the directory's final owner and mode: create it only.
    exec { "create ${config_dir}":
      path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
      command => "install -d -m 0750 -o root -g root ${config_dir}",
      creates => $config_dir,
    }
    -> file { "${config_dir}/local.env":
      ensure    => file,
      owner     => 'root',
      group     => 'root',
      mode      => '0600',
      content   => Sensitive($env),
      show_diff => false,
      before    => Package['wazuh-manager'],
    }
  }

  if $facts['os']['family'] == 'Debian' {
    apt::pin { 'wazuh-manager':
      packages => $package,
      priority => 1001,
      version  => $version_install,
      notify   => Class['apt::update'],
    }
  }

  package { 'wazuh-manager':
    ensure => $version_install,
    name   => $package,
  }

  # wazuh-manager.conf
  $indexer_ssl = {
    'certificate_authorities' => $indexer_ssl_certificate_authorities,
    'certificate'             => $indexer_ssl_certificate,
    'key'                     => $indexer_ssl_key,
  }

  $base_config = {
    'global'                  => {
      'agents_disconnection_time' => $agents_disconnection_time,
    },
    'logging'                 => {
      'log_format' => $log_format,
    },
    'remote'                  => {
      'https'  => {
        'port'          => $remote_https_port,
        'bind_addr'     => $remote_https_bind_addr,
        'global_prefix' => $remote_https_global_prefix,
      },
      'legacy' => {
        'enabled'  => $remote_legacy_enabled,
        'port'     => $remote_legacy_port,
        'protocol' => $remote_legacy_protocol,
        'local_ip' => $remote_legacy_local_ip,
      },
    },
    'auth'                    => {
      'disabled'          => $auth_disabled,
      'port'              => $auth_port,
      'use_source_ip'     => $auth_use_source_ip,
      'purge'             => $auth_purge,
      'use_password'      => $auth_use_password,
      'legacy_enrollment' => $auth_legacy_enrollment,
    },
    'vulnerability-detection' => {
      'enabled'              => $vulnerability_detection_enabled,
      'feed-update-interval' => $vulnerability_detection_feed_update_interval,
    },
    'indexer'                 => {
      'hosts' => $indexer_hosts,
      'ssl'   => $indexer_ssl.filter |$k, $v| { $v != undef },
    },
    'cluster'                 => {
      'name'      => $cluster_name,
      'node_name' => $cluster_node_name,
      'node_type' => $cluster_node_type,
      'key'       => $cluster_key,
      'port'      => $cluster_port,
      'bind_addr' => $cluster_bind_addr,
      'nodes'     => $cluster_nodes,
    },
  }

  $manager_config = deep_merge($base_config, $config)

  file { $config_file:
    ensure       => file,
    owner        => 'root',
    group        => 'wazuh-manager',
    mode         => '0660',
    content      => Sensitive("<!-- Managed by Puppet (wazuh::manager). -->\n<wazuh_config>\n${wazuh::manager_xml($manager_config)}</wazuh_config>\n"),
    show_diff    => false,
    validate_cmd => "${home}/bin/wazuh-manager-conf -f % validate",
    require      => Package['wazuh-manager'],
    notify       => Service['wazuh-manager'],
  }

  if $authd_password != undef {
    $authd_clear = $authd_password ? {
      Sensitive => $authd_password.unwrap,
      default   => $authd_password,
    }
    if $authd_clear.length < 16 {
      fail('authd_password: Wazuh 5.0 needs an enrollment password of at least 16 bytes')
    }
    file { "${config_dir}/authd.pass":
      ensure    => file,
      owner     => 'wazuh-manager',
      group     => 'wazuh-manager',
      mode      => '0640',
      content   => Sensitive("${authd_clear}\n"),
      show_diff => false,
      require   => Package['wazuh-manager'],
      notify    => Service['wazuh-manager'],
    }
  }

  $api_settings.each |String $key, Data $value| {
    file_line { "api.yaml ${key}":
      path    => "${home}/api/configuration/api.yaml",
      line    => "${key}: ${stdlib::to_json($value)}",
      match   => "^(# )?${key}:",
      require => Package['wazuh-manager'],
      notify  => Service['wazuh-manager'],
    }
  }

  $internal_options.each |String $key, Scalar $value| {
    file_line { "internal options ${key}":
      path    => "${config_dir}/wazuh-manager-internal-options.conf",
      line    => "${key}=${value}",
      match   => "^${key.regsubst('\\.', '\\\\.', 'G')}=",
      require => Package['wazuh-manager'],
      notify  => Service['wazuh-manager'],
    }
  }

  if $shared_agent_conf != undef {
    file { "${config_dir}/shared/default/agent.conf":
      ensure  => file,
      owner   => 'wazuh-manager',
      group   => 'wazuh-manager',
      mode    => '0660',
      content => $shared_agent_conf,
      require => Package['wazuh-manager'],
    }
  }

  # The 5.0 package is installed neither enabled nor started.
  service { 'wazuh-manager':
    ensure   => running,
    enable   => true,
    name     => $service,
    provider => 'systemd',
    require  => Package['wazuh-manager'],
  }

  if $manage_firewall {
    include firewall

    $legacy_enrollment = pick($auth_legacy_enrollment, $remote_legacy_enabled)
    $ports = {
      'https agents'      => $remote_https_port,
      'legacy agents'     => $remote_legacy_enabled ? { true => $remote_legacy_port, default => undef },
      'legacy enrollment' => ($legacy_enrollment and !$auth_disabled) ? { true => $auth_port, default => undef },
      'cluster'           => $cluster_port,
    }.filter |$k, $v| { $v != undef }

    $ports.each |String $what, Stdlib::Port $port| {
      firewall { "${port} wazuh-manager ${what}":
        dport => $port,
        proto => 'tcp',
        jump  => 'accept',
        state => ['NEW', 'RELATED', 'ESTABLISHED'],
      }
    }
  }
}
