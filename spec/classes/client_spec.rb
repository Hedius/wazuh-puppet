require 'spec_helper'
describe 'wazuh::agent' do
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

      context 'with a 5.x agent' do
        let(:params) do
          {
            wazuh_register_endpoint: 'manager.example.com',
            wazuh_reporting_endpoint: 'manager.example.com',
            agent_auth_password: 'secretsecretsecret',
            manager_ca: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_concat__fragment('ossec.conf_agent').with_content(%r{<endpoint>manager.example.com:1517</endpoint>}) }
        it { is_expected.to contain_concat__fragment('ossec.conf_agent').with_content(%r{<authorization_pass_path>}) }
        it { is_expected.to contain_concat__fragment('ossec.conf_agent').without_content(%r{<client_buffer>}) }
        it { is_expected.not_to contain_exec('agent-auth-linux') }

        context 'with ignore_binaries on a localfile' do
          let(:params) do
            super().merge(ossec_local_files: [{ 'location' => '/var/log/app/*.log', 'log_format' => 'syslog', 'ignore_binaries' => 'yes' }])
          end

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to contain_concat__fragment('ossec.conf_localfile').with_content(%r{<location>/var/log/app/\*.log</location>\n    <ignore_binaries>yes</ignore_binaries>}) }
        end
        it { is_expected.to contain_package('wazuh-agent').with_ensure('5.0.0-1') }
      end

      context 'with Office 365 and Microsoft Graph' do
        let(:params) do
          {
            wazuh_register_endpoint: 'manager.example.com',
            wazuh_reporting_endpoint: 'manager.example.com',
            office365: { 'corp' => { 'tenants' => { 't1' => { 'client_id' => 'cid', 'tenant_id' => 'tid', 'client_secret' => 'o365secret' } } } },
            ms_graph: { 'corp' => { 'tenants' => { 't1' => { 'client_id' => 'cid', 'tenant_id' => 'tid', 'secret_value' => 'graphsecret' } },
                                    'resources' => { 'security' => ['alerts_v2'] } } },
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_concat__fragment('ossec.conf_office365_corp').with_target('agent_ossec.conf') }
        it { is_expected.to contain_concat__fragment('ossec.conf_ms_graph_corp').with_target('agent_ossec.conf') }
        it 'writes the secrets into Sensitive fragments' do
          o365 = catalogue.resource('Concat::Fragment', 'ossec.conf_office365_corp')
          graph = catalogue.resource('Concat::Fragment', 'ossec.conf_ms_graph_corp')
          expect(o365.sensitive_parameters).to include(:content)
          expect(graph.sensitive_parameters).to include(:content)
          expect(o365[:content]).to match(%r{<client_secret>o365secret</client_secret>})
          expect(graph[:content]).to match(%r{<secret_value>graphsecret</secret_value>})
          expect(graph[:content]).to match(%r{<relationship>alerts_v2</relationship>})
        end
      end

      context 'with a 4.x agent' do
        let(:params) do
          {
            agent_package_version: '4.14.6',
            wazuh_register_endpoint: 'manager.example.com',
            wazuh_reporting_endpoint: 'manager.example.com',
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_concat__fragment('ossec.conf_agent').with_content(%r{<address>manager.example.com</address>}) }

        context 'with an allowlist' do
          let(:params) { super().merge(ossec_active_response_allowlist: ['10.0.0.0/8']) }

          it { is_expected.to compile.and_raise_error(%r{needs a 5.x agent}) }
        end
      end

      context 'with an active response allowlist' do
        let(:params) do
          {
            wazuh_register_endpoint: 'manager.example.com',
            wazuh_reporting_endpoint: 'manager.example.com',
            ossec_active_response_allowlist: ['10.0.0.0/8', '192.168.1.50', '2001:db8::/32'],
          }
        end

        it { is_expected.to compile.with_all_deps }
        it do
          is_expected.to contain_concat__fragment('Rendering active-response template')
            .with_content(%r{<allowlist>10.0.0.0/8</allowlist>\n\s*<allowlist>192.168.1.50</allowlist>\n\s*<allowlist>2001:db8::/32</allowlist>\n\s*</active-response>})
        end
      end

      context 'with a host name in the allowlist' do
        let(:params) do
          {
            wazuh_register_endpoint: 'manager.example.com',
            wazuh_reporting_endpoint: 'manager.example.com',
            ossec_active_response_allowlist: ['jump.example.com'],
          }
        end

        it { is_expected.to compile.and_raise_error(%r{ossec_active_response_allowlist}) }
      end
    end
  end
end
