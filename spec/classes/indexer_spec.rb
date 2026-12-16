require 'spec_helper'

CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".freeze
PKCS8 = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n".freeze

describe 'wazuh::indexer' do
  supported_os = [
    { 'operatingsystem' => 'Debian', 'operatingsystemrelease' => ['12'] },
  ]

  on_supported_os(supported_os: supported_os).each do |os, facts|
    context "on #{os}" do
      let(:facts) { facts }
      let(:pre_condition) { 'include apt' }

      context 'single node with defaults' do
        it { is_expected.to compile.with_all_deps }
        it { is_expected.not_to contain_exec('create /etc/wazuh-indexer') }
        it { is_expected.to contain_package('wazuh-indexer').with_ensure('5.0.0-1') }
        it { is_expected.to contain_apt__pin('wazuh-indexer').with_version('5.0.0-1') }
        it { is_expected.not_to contain_file('/etc/wazuh-indexer/certs') }
        it do
          is_expected.to contain_wazuh__yaml_list('opensearch.yml cluster.initial_cluster_manager_nodes')
            .with_values(['node-1'])
        end
        it { is_expected.to contain_wazuh__yaml_list('opensearch.yml path.repo') }
        it { is_expected.not_to contain_wazuh__yaml_list('opensearch.yml discovery.seed_hosts') }
        it { is_expected.not_to contain_wazuh__yaml_list('opensearch.yml plugins.security.nodes_dn') }
        it { is_expected.to contain_file_line('opensearch.yml network.host').with_line('network.host: "127.0.0.1"') }
        it 'writes path.repo in block style' do
          env = catalogue.resource('Exec', 'set path.repo in /etc/wazuh-indexer/opensearch.yml')[:environment]
          expect(env).to include("WAZUH_YAML_BLOCK=path.repo:\n- \"/var/lib/wazuh-indexer/backup\"")
        end
      end

      context 'cluster node with staged certificates' do
        let(:params) do
          {
            node_name: 'indexer-2',
            network_host: '10.0.0.2',
            initial_cluster_manager_nodes: ['indexer-1', 'indexer-2'],
            seed_hosts: ['10.0.0.1', '10.0.0.2'],
            nodes_dn: ['CN=indexer-1,OU=Wazuh,O=Wazuh,L=California,C=US', 'CN=indexer-2,OU=Wazuh,O=Wazuh,L=California,C=US'],
            admin_password: 'Adm1n.Password',
            kibanaserver_password: 'K1bana.Password',
            manager_password: 'Manag3r.Password',
            root_ca: CERT,
            node_cert: CERT,
            node_key: sensitive(PKCS8),
            admin_cert: CERT,
            admin_key: sensitive(PKCS8),
            settings: { 'cluster.default_number_of_replicas' => 1 },
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_exec('create /etc/wazuh-indexer') }
        it { is_expected.to contain_file('/etc/wazuh-indexer/local.env').that_comes_before('Package[wazuh-indexer]') }
        it { is_expected.to contain_file('/etc/wazuh-indexer/ca').with_mode('0750').that_comes_before('Package[wazuh-indexer]') }
        it { is_expected.to contain_file('/etc/wazuh-indexer/certs').with_mode('0750') }
        it do
          is_expected.to contain_file('/etc/wazuh-indexer/ca/root-ca.pem')
            .with_owner('root').with_group(nil).with_mode('0640')
            .that_comes_before('Package[wazuh-indexer]')
            .that_notifies('Service[wazuh-indexer]')
        end
        it { is_expected.to contain_file('/etc/wazuh-indexer/certs/indexer.pem').with_mode('0640').with_show_diff(true) }
        it { is_expected.to contain_file('/etc/wazuh-indexer/certs/indexer-key.pem').with_mode('0640').with_show_diff(false) }
        it { is_expected.to contain_file('/etc/wazuh-indexer/certs/admin.pem').with_mode('0600') }
        it { is_expected.to contain_file('/etc/wazuh-indexer/certs/admin-key.pem').with_mode('0600').with_show_diff(false) }
        it { is_expected.to contain_wazuh__yaml_list('opensearch.yml discovery.seed_hosts').with_values(['10.0.0.1', '10.0.0.2']) }
        it do
          is_expected.to contain_exec('set plugins.security.nodes_dn in /etc/wazuh-indexer/opensearch.yml')
            .that_requires('Package[wazuh-indexer]')
            .that_notifies('Service[wazuh-indexer]')
        end
        it 'lists every node DN' do
          env = catalogue.resource('Exec', 'set plugins.security.nodes_dn in /etc/wazuh-indexer/opensearch.yml')[:environment]
          expect(env).to include(
            "WAZUH_YAML_BLOCK=plugins.security.nodes_dn:\n" \
            "- \"CN=indexer-1,OU=Wazuh,O=Wazuh,L=California,C=US\"\n" \
            "- \"CN=indexer-2,OU=Wazuh,O=Wazuh,L=California,C=US\"",
          )
        end
        it do
          is_expected.to contain_file_line('opensearch.yml cluster.default_number_of_replicas')
            .with_line('cluster.default_number_of_replicas: 1')
        end
      end

      context 'with only part of the certificates' do
        let(:params) { { root_ca: CERT, node_cert: CERT } }

        it { is_expected.to compile.and_raise_error(%r{missing: node_key, admin_cert, admin_key}) }
      end

      context 'with a traditional RSA key' do
        let(:params) do
          {
            root_ca: CERT, node_cert: CERT, admin_cert: CERT, admin_key: PKCS8,
            node_key: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
          }
        end

        it { is_expected.to compile.and_raise_error(%r{node_key must be an unencrypted PKCS#8 key}) }
      end
    end
  end
end

describe 'wazuh::securityadmin' do
  let(:facts) { { os: { family: 'Debian' }, kernel: 'Linux' } }
  let(:pre_condition) { "service { 'wazuh-indexer': }" }

  it { is_expected.to contain_exec('Initialize the Opensearch security index in Wazuh indexer').with_command(%r{indexer-security-init.sh && touch}) }

  context 'with a host' do
    let(:params) { { indexer_network_host: '10.0.0.1' } }

    it { is_expected.to contain_exec('Initialize the Opensearch security index in Wazuh indexer').with_command(%r{indexer-security-init.sh -ho 10.0.0.1 && touch}) }
  end
end
