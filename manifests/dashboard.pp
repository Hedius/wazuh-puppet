# Copyright (C) 2015, Wazuh Inc.
# @summary Installs and configures a Wazuh 5.0 dashboard.
#
# The 5.0 package mints its own CA, issues its certificate and, on a host that
# also runs the indexer and the manager, imports their CAs and stores the
# `kibanaserver` and `wazuh-internal-client` passwords in its keystore. Declare
# wazuh::indexer and wazuh::manager before this class on such a host.
#
# `opensearch_dashboards.yml` is rendered whole from the defaults the package
# ships, deep-merged with `config`. Do not put passwords in it: a value in the
# file takes precedence over the keystore.
#
# The 4.x plugin file `wazuh.yml` is gone in 5.0. Its settings moved to
# `wazuh_core.hosts.*` and `healthcheck.*` in this file, or to Advanced settings
# (`timeout`, `enrollment.dns`, `reports.csv.maxRows`, `check_updates.enabled`),
# which `uiSettings.overrides.<name>` keys here can force for every tenant.
#
# @param version
#   Wazuh version to install.
# @param revision
#   Optional package revision (see wazuh::package_version).
# @param package
#   Package name.
# @param service
#   Service name.
# @param server_host
#   `server.host`.
# @param server_port
#   `server.port`.
# @param indexer_hosts
#   `opensearch.hosts`.
# @param api_url
#   URL of the Server API of the `default` host.
# @param api_port
#   Port of the Server API of the `default` host.
# @param api_run_as
#   `run_as` of the `default` host.
# @param cert_sans
#   SANs of the dashboard certificate (`WAZUH_DASHBOARD_CERT_SANS`), read at installation only.
# @param config
#   Deep-merged over the default `opensearch_dashboards.yml`.
class wazuh::dashboard (
  String[1] $version = '5.0.0',
  Optional[Variant[String[1], Integer]] $revision = undef,
  String[1] $package = 'wazuh-dashboard',
  String[1] $service = 'wazuh-dashboard',

  String[1] $server_host = '0.0.0.0',
  Stdlib::Port $server_port = 443,
  Variant[String[1], Array[String[1], 1]] $indexer_hosts = 'https://localhost:9200',
  String[1] $api_url = 'https://localhost',
  Stdlib::Port $api_port = 55000,
  Boolean $api_run_as = true,
  Array[String[1]] $cert_sans = [],

  Hash $config = {},
) {
  $config_dir = '/etc/wazuh-dashboard'
  $config_file = "${config_dir}/opensearch_dashboards.yml"
  $version_install = wazuh::package_version($version, $revision)

  unless $cert_sans.empty {
    exec { "create ${config_dir}":
      path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
      command => "install -d -m 0750 -o root -g root ${config_dir}",
      creates => $config_dir,
    }
    -> file { "${config_dir}/local.env":
      ensure  => file,
      owner   => 'root',
      group   => 'root',
      mode    => '0600',
      content => wazuh::env_file({ 'WAZUH_DASHBOARD_CERT_SANS' => $cert_sans.join(',') }),
      before  => Package['wazuh-dashboard'],
    }
  }

  if $facts['os']['family'] == 'Debian' {
    apt::pin { 'wazuh-dashboard':
      packages => $package,
      priority => 1001,
      version  => $version_install,
      notify   => Class['apt::update'],
    }
  }

  package { 'wazuh-dashboard':
    ensure => $version_install,
    name   => $package,
  }

  # The defaults of the 5.0 package (config/opensearch_dashboards.prod.yml).
  $default_config = {
    'server.host'                              => $server_host,
    'server.port'                              => $server_port,
    'opensearch.hosts'                         => $indexer_hosts,
    'opensearch.ssl.verificationMode'          => 'full',
    'opensearch.requestHeadersAllowlist'       => ['securitytenant', 'Authorization'],
    'opensearch_security.multitenancy.enabled' => false,
    'opensearch_security.readonly_mode.roles'  => ['kibana_read_only'],
    'server.ssl.enabled'                       => true,
    'server.ssl.key'                           => "${config_dir}/certs/dashboard-key.pem",
    'server.ssl.certificate'                   => "${config_dir}/certs/dashboard.pem",
    'opensearch.ssl.certificateAuthorities'    => ["${config_dir}/certs/indexer-ca.pem"],
    'uiSettings.overrides.defaultRoute'        => '/app/wz-home',
    'opensearch_security.session.ttl'          => 900000,
    'opensearch_security.session.keepalive'    => true,
    'wazuh_core.hosts'                         => {
      'default' => {
        'url'      => $api_url,
        'port'     => $api_port,
        'username' => 'wazuh-internal-client',
        'run_as'   => $api_run_as,
        'ca'       => "${config_dir}/certs/manager-ca.pem",
      },
    },
    'wazuh_check_updates.ctiRegistrationUiEnabled' => true,
  }

  # The package checks that the file is root's and not writable by others.
  file { $config_file:
    ensure  => file,
    owner   => 'root',
    group   => 'wazuh-dashboard',
    mode    => '0640',
    content => stdlib::to_yaml(deep_merge($default_config, $config)),
    require => Package['wazuh-dashboard'],
    notify  => Service['wazuh-dashboard'],
  }

  # The 5.0 package is installed neither enabled nor started.
  service { 'wazuh-dashboard':
    ensure     => running,
    enable     => true,
    hasrestart => true,
    name       => $service,
    provider   => 'systemd',
    require    => Package['wazuh-dashboard'],
  }
}
