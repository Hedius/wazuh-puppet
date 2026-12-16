require 'spec_helper'
describe 'wazuh::manager' do
  supported_os = [
    { 'operatingsystem' => 'Debian', 'operatingsystemrelease' => ['12'] },
    { 'operatingsystem' => 'Ubuntu', 'operatingsystemrelease' => ['24.04'] },
  ]

  on_supported_os(supported_os: supported_os).each do |os, facts|
    context "on #{os}" do
      let(:facts) do
        facts.merge(concat_basedir: '/dummy')
      end
      # The module uses apt::pin and expects the apt class to be declared elsewhere.
      let(:pre_condition) { 'include apt' }

      context 'with defaults for all parameters' do
        it do
          expect { is_expected.to compile.with_all_deps }.to raise_error(%r{cluster_key})
        end
      end

      context 'with a cluster key' do
        let(:params) do
          {
            cluster_key: 'abcdefghijklmnopqrstuvwxyz012345',
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_package('wazuh-manager').with_ensure('5.0.0-1') }
        it { is_expected.to contain_file('/etc/wazuh-manager/wazuh-manager.conf').with_validate_cmd(%r{wazuh-manager-conf}) }
        it { is_expected.to contain_service('wazuh-manager').with_ensure('running').with_enable(true) }
        it { is_expected.not_to contain_file('/etc/wazuh-manager/authd.pass') }
      end

      context 'as a cluster worker with staged certificates' do
        cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        key = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
        let(:params) do
          {
            cluster_key: 'abcdefghijklmnopqrstuvwxyz012345',
            cluster_node_name: 'worker-1',
            cluster_node_type: 'worker',
            cluster_bind_addr: '0.0.0.0',
            cluster_nodes: ['10.0.0.3'],
            indexer_hosts: ['https://10.0.0.1:9200', 'https://10.0.0.2:9200'],
            api_password: 'Ap1.Password.x',
            wui_password: 'Wu1.Password.x',
            indexer_password: 'Manag3r.Password',
            root_ca: cert,
            remoted_cert: cert,
            remoted_key: sensitive(key),
            apid_cert: cert,
            apid_key: sensitive(key),
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/wazuh-manager/local.env').that_comes_before('Package[wazuh-manager]') }
        it { is_expected.to contain_file('/etc/wazuh-manager/ca').with_mode('0700').with_group('root') }
        it { is_expected.to contain_file('/etc/wazuh-manager/certs').with_mode('0750').with_group(nil) }
        it { is_expected.to contain_file('/etc/wazuh-manager/ca/root-ca.pem').with_mode('0644').that_comes_before('Package[wazuh-manager]') }
        it { is_expected.to contain_file('/etc/wazuh-manager/certs/root-ca.pem').with_mode('0640').with_content(cert) }
        it { is_expected.to contain_file('/etc/wazuh-manager/certs/indexer-ca.pem').with_mode('0640').with_content(cert) }
        it { is_expected.to contain_file('/etc/wazuh-manager/certs/remoted-key.pem').with_mode('0640').with_show_diff(false) }
        it { is_expected.to contain_file('/etc/wazuh-manager/certs/apid.pem').that_notifies('Service[wazuh-manager]') }
        it 'renders the worker and both indexers' do
          content = catalogue.resource('File', '/etc/wazuh-manager/wazuh-manager.conf')[:content]
          content = content.unwrap if content.respond_to?(:unwrap)
          expect(content).to include('<node_type>worker</node_type>')
          expect(content).to include('<host>https://10.0.0.2:9200</host>')
          expect(content).to match(%r{<nodes>\s*<node>10.0.0.3</node>\s*</nodes>})
        end
      end

      context 'with only part of the certificates' do
        let(:params) do
          {
            cluster_key: 'abcdefghijklmnopqrstuvwxyz012345',
            root_ca: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
          }
        end

        it { is_expected.to compile.and_raise_error(%r{missing: remoted_cert, remoted_key, apid_cert, apid_key}) }
      end

      context 'with an invalid cluster key' do
        let(:params) do
          {
            cluster_key: 'too-short',
          }
        end

        it { is_expected.to compile.and_raise_error(%r{cluster_key}) }
      end
    end
  end
end
