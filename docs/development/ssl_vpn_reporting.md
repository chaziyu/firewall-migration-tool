# FortiGate SSL VPN reporting

The source models retain explicit configuration and additional settings unchanged. The SSL VPN report adds scoped listener and portal observations, authentication-to-portal mappings, client pool range resolution, and candidate SSL VPN ingress policies (direct native interface or uniquely identified zone). These are configuration observations, not verified sessions, authorization or reachability.

The split-tunneling default is applied only to omitted fields on explicitly enabled IPv4 tunnel portals for exact releases 7.2.11 and 7.4.3, based on the corresponding official Fortinet CLI reference. Login attempt and timeout defaults are documented for 7.2.13 and 7.4.11 only. Other release defaults remain unknown. The original fields remain distinct in CSV and Excel. Routing exclusions and policy-derived routes require further evaluation.

The singleton settings page prioritizes connection settings and configuration readiness. The settings view includes a same-VDOM portal summary; native portal inventory remains accessible separately. The SSL-to-IPsec assistant includes the same observations and explicitly warns when its listener is a placeholder. Drafts remain subject to engineer verification.

Run the FortiGate VPN, web-report and Excel tests and the frontend build before release.
