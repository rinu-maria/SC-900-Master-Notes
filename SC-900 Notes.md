# SC-900 Final Master Notes

> **Microsoft Security, Compliance and Identity Fundamentals** (exam SC-900): one-file revision notes built to remember concepts and tell similar services apart.

![Exam](https://img.shields.io/badge/Exam-SC--900-blue) ![Skills outline](https://img.shields.io/badge/Skills%20outline-Oct%2021%2C%202026-informational) ![Status](https://img.shields.io/badge/Notes-Unofficial-lightgrey)

> [!NOTE]
> Unofficial community study notes. Not affiliated with or endorsed by Microsoft. Product names and features change often, so check [Microsoft Learn](https://learn.microsoft.com/credentials/certifications/exams/sc-900/) and the official study guide for the latest. Last updated: November 2026.

## Contents

- [Part 1: Security, compliance and identity concepts](#part-1-security-compliance-and-identity-concepts)
- [Part 2: Microsoft Entra (identity and access)](#part-2-microsoft-entra-identity-and-access)
- [Part 3: Microsoft security solutions](#part-3-microsoft-security-solutions)
- [Part 4: Microsoft compliance solutions (Purview, Priva, Trust)](#part-4-microsoft-compliance-solutions-purview-priva-trust)
- [Part 5: Don't confuse these: the pairs that cost marks](#part-5-dont-confuse-these-the-pairs-that-cost-marks)
- [Part 6: Keyword to answer: the last-night sheet](#part-6-keyword-to-answer-the-last-night-sheet)
- [Part 7: Mnemonics and quick orderings](#part-7-mnemonics-and-quick-orderings)
- [Part 8: Common pitfalls and outdated points](#part-8-common-pitfalls-and-outdated-points)

---

Compiled from Microsoft Learn learning paths, the official SC-900 study guide (skills outline effective Oct 21, 2026) and exam-style practice. Built to be easy to remember and to tell similar concepts apart.

## How to use this file

- **First pass (Parts 1 to 4):** read once, organised by exam area. Every table ends with a keyword to remember.
- **Second pass (Part 5):** the confusing pairs. This is where most exam marks are lost, so learn the 'tell them apart' column.
- **Final night (Parts 6 to 8):** keyword to answer sheet, mnemonics, and the common pitfalls.

## Exam areas and weights

| Exam area | Weight | Parts here |
|---|---|---|
| **Concepts of security, compliance and identity** | 10-15% | Part 1 |
| **Capabilities of Microsoft Entra (identity and access)** | 25-30% | Part 2 |
| **Capabilities of Microsoft security solutions** | 35-40% | Part 3 |
| **Capabilities of Microsoft compliance solutions** | 20-25% | Part 4 |

Pass mark is 700 out of 1000 (scaled, so not exactly 70%). Question styles: single choice, select two or three, Yes/No statement sets, matching, ordering, scenarios. Security solutions is the biggest block, so Part 3 deserves the most time.

## The 15 golden rules

| # | Rule |
|---|---|
| **1** | **Authentication = who are you? Authorization = what can you do?** Authentication always comes first. |
| **2** | **Always yours:** data, accounts/identities, devices, people. **Always Microsoft (cloud):** physical datacenter, network, hosts. Everything else shifts with IaaS, PaaS, SaaS. |
| **3** | **Zero Trust:** verify explicitly, use least-privilege access, assume breach. JIT/JEA = least privilege. |
| **4** | **Hash = one-way** (integrity, passwords). **Encryption = reversible.** Private key signs, public key verifies. HTTPS uses both asymmetric and symmetric. |
| **5** | **Conditional Access** = if-then policy engine, evaluated after first-factor sign-in, needs Entra P1. **PIM and ID Protection need P2.** |
| **6** | **Entra roles** manage the directory. **Azure RBAC** manages Azure resources. A Global Administrator has no automatic Azure resource access. |
| **7** | **NSG** (L3/L4, lowest priority number wins) \| **Azure Firewall** (central, FQDN) \| **WAF** (L7 web attacks) \| **DDoS** (L3/L4 floods) \| **Bastion** (RDP/SSH, no public IP). |
| **8** | **Defender for Cloud** = Azure/AWS/GCP infrastructure. **Cloud Apps** = SaaS and shadow IT. **Identity** = on-premises AD. **Endpoint** = devices. **Office 365** = email and collaboration. |
| **9** | **SIEM detects and analyses. SOAR automates the response.** Sentinel playbooks are built on Azure Logic Apps. |
| **10** | **Sensitivity label** protects. **DLP** prevents leaks. **Retention** keeps or deletes. **Record** locks content. |
| **11** | **Compliance Manager** assesses YOUR organization (score is progress, not a guarantee). **Service Trust Portal** holds MICROSOFT's audit reports. |
| **12** | **Content explorer** = what and where. **Activity explorer** = what happened to it. |
| **13** | **eDiscovery** = legal search, hold, export. **Audit** = who did what, when. |
| **14** | **Purview** portal = compliance. **Defender** portal = security operations. **Entra** admin center = identity. The Microsoft 365 admin center is NOT the compliance portal. |
| **15** | Read for **NOT**, for **how many** to select, and for the **one detail** that decides between two similar services (public IP? on-premises? SaaS? who owns it?). |

---

## Part 1: Security, compliance and identity concepts

*Exam weight 10-15%*

### 1.1 Shared responsibility model

C = Customer, M = Microsoft, S = Shared. The more 'managed' the service (towards SaaS), the more Microsoft owns.

| Responsibility | On-prem | IaaS | PaaS | SaaS |
|---|---|---|---|---|
| **Information and data** | C | C | C | C |
| **Devices (mobile and PCs)** | C | C | C | C |
| **Accounts and identities** | C | C | C | C |
| **Identity and directory infrastructure** | C | S | S | S |
| **Applications** | C | C | S | M |
| **Network controls** | C | S | S | M |
| **Operating system** | C | C | M | M |
| **Physical hosts, network, datacenter** | C | M | M | M |

> [!TIP]
> **REMEMBER:** DDA = Data, Devices, Accounts are ALWAYS the customer's. Physical is ALWAYS Microsoft's in any cloud model. IaaS to PaaS shifts the OS to Microsoft; PaaS to SaaS shifts applications and network controls.

### 1.2 Defense in depth (outside to inside)

| Layer | Protects with | Examples to recognise |
|---|---|---|
| **Physical** | Datacenter access control | Badges, cameras, locked racks |
| **Identity and access** | Who gets in | SSO, MFA, Conditional Access |
| **Perimeter** | Edge of the network | DDoS Protection, firewalls |
| **Network** | Limit lateral movement | Segmentation, NSGs, deny by default |
| **Compute** | VMs and servers | Patching, endpoint protection, closing management ports |
| **Application** | Code and secrets | Secure development, Key Vault for secrets |
| **Data** | Information itself | Encryption, sensitivity labels |

> [!TIP]
> **REMEMBER:** Defense in depth = layers; if one fails the next still protects. NSG to restrict subnet-to-subnet traffic = NETWORK layer. DDoS and firewall in front = PERIMETER.

### 1.3 Zero Trust

| Principle | Meaning | Examples |
|---|---|---|
| **Verify explicitly** | Authenticate and authorize using all available signals | MFA, location, device health, risk |
| **Use least privilege access** | Give only the access needed, only when needed | JIT, JEA, risk-based adaptive policies, RBAC |
| **Assume breach** | Design as if an attacker is already inside | Segmentation, end-to-end encryption, analytics to detect threats |

**Six pillars:** Identities, Endpoints, Applications, Data, Infrastructure, Network. Tagline: never trust, always verify. Being inside the corporate network or domain-joined gives NO automatic trust.

### 1.4 CIA triad, encryption, hashing

| Term | Simple meaning | Exam hook |
|---|---|---|
| **Confidentiality** | Only authorized people can read data | Encryption, access control, labels |
| **Integrity** | Data is not altered | Hashing, digital signatures |
| **Availability** | Data and services are usable when needed | Redundancy, DDoS protection. **Ransomware that locks files = availability** |
| **Symmetric encryption** | ONE shared key to encrypt and decrypt; fast | Used for bulk data |
| **Asymmetric encryption** | Key PAIR: public key and private key | Used for identity and key exchange |
| **HTTPS** | Asymmetric to prove identity and swap a key, then symmetric for the data | Uses both |
| **Hashing** | ONE-WAY, fixed-length output, no key, cannot be reversed | Integrity and password storage |
| **Salting** | Unique random value added to each password before hashing | Defeats rainbow tables; same password gives different hashes |
| **Digital signature** | **Private key signs. Public key verifies.** | Proves origin and integrity |
| **At rest vs in transit** | Stored data vs data moving over a network | Encrypt both. TDE = Azure SQL at rest. Azure Disk Encryption = VM disks. Azure Storage is encrypted at rest by default |

> [!TIP]
> **REMEMBER:** Password storage answer = hash with a unique salt using a slow algorithm (bcrypt, PBKDF2). Base64 is encoding, NOT security. Encryption is reversible, so it is wrong for passwords.

### 1.5 Governance, risk, compliance and data location

| Term | Meaning |
|---|---|
| **Governance** | The rules, policies and processes that direct the organization |
| **Risk** | Identifying and reducing threats and weaknesses |
| **Compliance** | Following laws, regulations and standards |
| **Data residency** | **WHERE** data is physically stored (country or region) |
| **Data sovereignty** | **WHOSE LAWS** apply to data because of where it is stored |
| **Data privacy** | Rights over personal data and how it is used |
| **GDPR** | EU personal data privacy law (includes breach notification) |
| **HIPAA** | US protected health information |
| **PCI-DSS** | Payment card data |
| **SOX** | Accurate financial reporting for public companies |
| **ISO 27001** | International information security management standard |

### 1.6 Identity concepts and protocols

| Term | Meaning | Tell apart |
|---|---|---|
| **Authentication (AuthN)** | Proving who you are | Happens FIRST |
| **Authorization (AuthZ)** | Deciding what you may access | Happens SECOND. 'Signed in but access denied' = authorization failed |
| **Identity provider (IdP)** | Creates, maintains and authenticates identities; issues tokens | Example: Microsoft Entra ID |
| **Directory service** | Central database of identities, groups and resources | Example: AD DS (on-premises) |
| **Federation** | Trust between organizations or domains; sign in with your own credentials elsewhere | Gives SSO across the trust |
| **SSO** | One sign-in gives access to many apps |  |
| **SAML** | XML-based federation and SSO protocol | Older, widely used by SaaS |
| **OAuth 2.0** | Token-based AUTHORIZATION (delegated access without sharing the password) | Authorization |
| **OpenID Connect** | AUTHENTICATION layer built on top of OAuth 2.0 | Authentication |
| **Kerberos / NTLM** | Traditional on-premises AD authentication protocols | Entra ID uses modern token-based auth instead |
| **Modern auth flow order** | User sends credentials -> IdP validates (and MFA) -> IdP issues signed token with claims -> client presents token to the app | Order question: C-B-D-A style |

**Entra ID vs AD DS vs Entra Domain Services:** Entra ID is cloud IAM (modern auth). AD DS is on-premises (Kerberos, NTLM). Entra Domain Services gives managed domain controllers in Azure (domain join, LDAP, Kerberos) without you running DCs.

### 1.7 Common attacks and threats

| Threat | What it is | Fix or product |
|---|---|---|
| **Brute force** | MANY passwords against ONE account | Smart lockout, MFA |
| **Password spray** | A FEW common passwords against MANY accounts (stays under lockout) | Banned password lists, smart lockout, MFA, ID Protection |
| **Phishing / spear phishing** | Fake messages; spear = targeted at specific people or groups | Defender for Office 365 (Safe Links, anti-phishing), phishing-resistant MFA |
| **Man-in-the-middle (MITM)** | Attacker intercepts traffic between two parties | Encryption in transit (TLS) |
| **DDoS** | Floods a service. Types: volumetric, protocol, resource-layer | Azure DDoS Protection |
| **Ransomware** | Encrypts files and demands payment | Defender for Endpoint, backups (availability impact) |
| **Pass-the-hash** | Reuses a stolen password hash without knowing the password | Defender for Identity |
| **Golden Ticket / Kerberoasting** | Forged or abused Kerberos tickets in AD | Defender for Identity |
| **Lateral movement** | Attacker hops from one compromised system to another | Segmentation (network layer), Defender for Identity |
| **Shadow IT** | Cloud apps used without IT approval or visibility | Defender for Cloud Apps (Cloud Discovery) |
| **SQL injection / XSS** | Web application attacks at layer 7 | Web Application Firewall |
| **Insider threat** | Risky or malicious actions by people inside | Insider Risk Management |

> [!WARNING]
> **TRAP:** Password spray and MITM are NOT DDoS attacks.

---

## Part 2: Microsoft Entra (identity and access)

*Exam weight 25-30%*

### 2.1 The Entra product family: one line each

| Product | What it does | Keyword |
|---|---|---|
| **Entra ID** | Cloud identity and access management (IAM): sign-in, SSO, MFA, Conditional Access | Core IAM |
| **ID Governance** | Automates access requests, assignments, reviews, lifecycle (entitlement management, lifecycle workflows, access reviews, PIM) | Manage who has access |
| **ID Protection** | Detects risky users and risky sign-ins; risk-based remediation | Identity risk |
| **Permissions Management** | CIEM: finds unused and over-privileged permissions across Azure, AWS, GCP | Multicloud permissions |
| **Verified ID** | Issues and verifies digital credentials using decentralized identifiers (DID) | Prove a claim (diploma, employment) |
| **External ID** | Secure access for people outside the organization (partners, guests, customers) | B2B and customers (CIAM) |
| **Workload ID** | Identities for non-human workloads: apps, services, containers | Non-human identity |
| **Agent ID** | Manages and secures AI agent identities | AI agents |
| **Private Access** | Remote access to private/internal apps without a traditional VPN (Zero Trust network access) | Internal resources |
| **Internet Access** | Secures access to the internet, SaaS and Microsoft 365; web content filtering | Internet and websites |
| **Domain Services** | Managed domain controllers in Azure (LDAP, Kerberos, domain join) | AD DS without running DCs |

Private Access + Internet Access together = **Global Secure Access**, Microsoft's Security Service Edge (SSE) with identity-aware, Zero Trust access.

### 2.2 Identity types

| Type | Details | Tell apart |
|---|---|---|
| **User** | Member (employee) or guest (external) |  |
| **Group** | **Security group**: access control, can hold users, devices, service principals. **Microsoft 365 group**: collaboration (Teams, SharePoint, Outlook). Dynamic membership = rule-based on attributes (needs P1) | M365 groups are not distribution lists |
| **Service principal** | Identity of an APPLICATION in a tenant. You register the app; a service principal is created in each tenant that uses it. YOU manage secrets or certificates | Manual credential rotation |
| **Managed identity** | Identity for an AZURE RESOURCE, fully managed by Azure; no credentials in code | No secrets to manage |
| **System-assigned MI** | Tied to ONE resource; created and deleted with it; not shareable | Lifecycle of the resource |
| **User-assigned MI** | Standalone resource; survives deletion of resources; shareable across resources | Independent and reusable |
| **Application object** | The app registration (the global definition of the app) | Template; service principal is the instance |
| **Workload identity** | Umbrella: identities used by apps, services, containers (managed identities or service principals) | Non-human |
| **Agent identity blueprint** | Reusable TEMPLATE for a type of AI agent; holds credentials and policies | Template |
| **Agent identity** | One agent INSTANCE made from a blueprint: unique ID, display name, sponsor, no credentials of its own | Instance |
| **Agent sponsor** | Human user or group accountable for the agent | Accountability |
| **Attended (on-behalf-of)** | Agent acts for a user using delegated permissions | User present |
| **Unattended** | Agent acts on its own using its own roles | Autonomous |
| **Agent Registry** | Central metadata and discovery of agents in the tenant | Catalog |

### 2.3 Device identities

| State | Meaning | Typical device |
|---|---|---|
| **Entra registered** | Device known to Entra; user signs in with a LOCAL or personal account | Personal phone or laptop (BYOD) |
| **Entra joined** | Joined to Entra ID (cloud); user signs in with an organization account | Organization-owned, cloud-first |
| **Entra hybrid joined** | Joined to on-premises AD AND registered in Entra ID | Organization-owned in a hybrid estate |

> [!WARNING]
> **TRAP:** Personal device = registered. Hybrid joined is NOT 'joined only to on-premises AD' (that is simply domain joined).

### 2.4 Hybrid identity

| Method | How it works | Pick it when |
|---|---|---|
| **Password hash sync (PHS)** | Syncs a HASH OF THE PASSWORD HASH from on-premises AD to Entra ID; sign-in is validated in the cloud | Simplest; gives SSO without AD FS |
| **Pass-through auth (PTA)** | Entra ID passes the password to on-premises AD for validation through lightweight agents | Must validate on-premises, no hashes in cloud, no AD FS |
| **Federation (AD FS)** | An on-premises federation service authenticates users | Existing federation needs; most infrastructure |

| Tool or term | What it is |
|---|---|
| **Entra Connect Sync** | Earlier synchronization tool; heavier; traditional approach |
| **Entra Cloud Sync** | Newer; **lightweight cloud provisioning agent**; configuration in the cloud; multiple agents for availability; supports disconnected multi-forest. Recommended direction for new deployments |
| **SCIM** | Standard for AUTOMATED provisioning and deprovisioning of users and groups between systems |
| **Password writeback** | Writes password changes made in the cloud (for example with SSPR) BACK to on-premises AD |
| **AD FS** | Federation service. It is NOT a synchronization tool |

### 2.5 External ID

| Item | Meaning | Clue |
|---|---|---|
| **Workforce tenant** | Employees, internal apps and organizational resources (partners can be invited as guests) | Internal |
| **External tenant** | Apps published to consumers or business customers | Customer-facing |
| **B2B collaboration** | Employees invite external business guests; guest is ADDED to your directory and uses their own home credentials | Guest object in your directory |
| **B2B direct connect** | Mutual trust between two Entra organizations; Teams shared channels; user is NOT added as a guest | Teams shared channels, no guest |
| **CIAM (B2C)** | Customer identity: self-service registration, personalized sign-in, SSO for customer apps | Customer sign-up |

*Billing detail, low exam priority:* MAU = monthly active users; Entra ID P1/P2 include the first 50,000 MAUs; P1 is the minimum edition. Verify on the pricing page if it matters to you.

### 2.6 Authentication

| Factor type | Examples |
|---|---|
| **Something you KNOW** | Password, PIN, security question |
| **Something you HAVE** | Phone, authenticator app code, hardware token, security key |
| **Something you ARE** | Fingerprint, face |

> [!TIP]
> **REMEMBER:** MFA = two DIFFERENT categories. Password + authenticator code = know + have (yes). Password + PIN or password + security question = know + know (no). Fingerprint + face = are + are (no).

| Method | Strength and notes |
|---|---|
| **Password** | Weakest; phishable |
| **SMS and voice call** | Convenient but interceptable; voice is secondary only |
| **Authenticator app (push or code)** | Good MFA; also passwordless sign-in. Push alone is not phishing-resistant |
| **OATH tokens** | Software (apps) or hardware tokens; hardware is secondary only |
| **Windows Hello for Business** | Passwordless; PIN or biometric bound to the device. **Phishing-resistant** |
| **FIDO2 security key** | Passwordless hardware key. **Phishing-resistant** |
| **Passkeys** | Passwordless, FIDO-based |
| **Certificate-based auth (CBA)** | Uses digital certificates. **Phishing-resistant** |
| **Temporary Access Pass (TAP)** | Time-limited code to bootstrap passwordless registration (new hire, lost device) |

> [!TIP]
> **REMEMBER:** Phishing-resistant trio: FIDO2, Windows Hello for Business, certificate-based authentication.

| Feature | Key facts |
|---|---|
| **SSPR** | Users reset their own password. Needs: admin enabled it, eligible license, user REGISTERED methods (two or more recommended). Methods: **AEPS** = App notification/code, Email, Phone (mobile/office), Security questions. Cloud-only SSPR is available in free tier; writeback needs P1 |
| **Password protection** | **Global banned list** (Microsoft-maintained) + **custom banned list** (admin-defined, P1) + **smart lockout** (blocks brute force and spray attempts) + on-premises password protection |
| **Security defaults** | Free baseline settings (for example require MFA registration); use when you have no Conditional Access |

### 2.7 Conditional Access (the Zero Trust policy engine)

| Part | Content |
|---|---|
| **Signals (IF)** | User/group, location or IP, device, application, real-time risk (ID Protection), Defender for Cloud Apps |
| **Decisions (THEN)** | **Block** or **Grant** (grant can require MFA, compliant device, hybrid joined device, approved app, password change, terms of use) |
| **Session controls** | Sign-in frequency, persistent browser, **limit actions on documents (browser-only, no download)** via app enforced restrictions or Defender for Cloud Apps |
| **Facts** | Needs Entra ID P1. Enforced AFTER first-factor authentication. Report-only mode logs what would happen. **Device compliance rules are created in Intune**; Conditional Access only REQUIRES a compliant device |

### 2.8 Roles and access control

|  | Entra roles | Azure RBAC |
|---|---|---|
| **Manages** | Entra ID directory (users, groups, tenant settings) | Azure resources (VMs, storage, networks) |
| **Examples** | Global Administrator, User Administrator, Security Reader | Owner, Contributor, Reader, User Access Administrator |
| **Scope** | Tenant (or administrative unit) | Management group > subscription > resource group > resource (inherited downwards) |
| **Trap** | Global Administrator does NOT automatically get Azure resource permissions (it can elevate access, but not by default) | Assignment at subscription scope applies to everything below it |

| Azure role | Can do |
|---|---|
| **Owner** | Everything, including assigning roles to others |
| **Contributor** | Create and manage ALL resources, but CANNOT assign roles |
| **Reader** | View only |
| **User Access Administrator** | Manage user access to Azure resources only |

### 2.9 Identity governance and protection

| Feature | What it does | Exam keywords |
|---|---|---|
| **Entitlement management** | **Access packages** bundle groups, apps, sites. Users request, approvers approve, access EXPIRES automatically. Delegated creation; external users invited then removed when access ends | Bundle, request, approval, expiry, partners |
| **Lifecycle workflows** | Automates joiner, mover, leaver tasks (HR-driven) | Employee leaves, onboarding |
| **Access reviews** | Periodic, manual recertification: 'does this person still need access?' Users, managers or reviewers can review; supports self-review and multi-stage reviews. Entra ID only | Periodically confirm, stale access, guests |
| **PIM** | **Just-in-time**, time-bound, approval-based, notified and audited privileged access. Works for Entra roles, Azure roles, groups. Needs P2 | Admin only when needed, standing access |
| **Permissions Management (CIEM)** | CONTINUOUS analysis of permission USE across Azure, AWS, GCP; finds over-privileged and unused permissions | Multicloud, unused permissions |
| **ID Protection** | Risk detections, risk levels (low/medium/high), risk-based policies; needs P2 | Risky user, risky sign-in |

| PIM term | Meaning |
|---|---|
| **Eligible** | CAN activate the role when needed (must activate, possibly with justification, MFA, approval). No active permission until then |
| **Active** | Already has the permissions |

| ID Protection risk | Examples | Typical response |
|---|---|---|
| **User risk (is the ACCOUNT compromised?)** | Leaked credentials, suspicious user activity | Force secure password change, block |
| **Sign-in risk (is THIS sign-in suspicious?)** | Anonymous IP, atypical travel, malware-linked IP, password spray | Require MFA, block |

**Entra Verified ID:** decentralized identity based on DID standards; the user owns and controls the identity; issues verifiable credentials (diploma, employment) stored in a wallet such as Microsoft Authenticator; verification uses minimal disclosure and needs no call to the issuer.

### 2.10 Entra licence cheat sheet

| Edition | Feature highlights to remember |
|---|---|
| **Free** | Security defaults, SSO, basic MFA, cloud-only SSPR, Identity Secure Score (ALL editions) |
| **P1** | **Conditional Access**, custom banned passwords, dynamic groups, SSPR writeback, hybrid features |
| **P2** | Everything in P1 + **ID Protection** + **PIM** (and governance features such as entitlement management) |

---

## Part 3: Microsoft security solutions

*Exam weight 35-40%  (the biggest block: spend the most time here)*

### 3.1 Azure network security: tell the services apart

| Service | What it is and does | Layer | Keyword |
|---|---|---|---|
| **NSG** | Allow/deny inbound and outbound traffic by source/destination IP, port, protocol. Applied to a SUBNET and/or NIC. Stateful, free. Rules run in ascending priority; LOWEST number first; stops at first match | L3/L4 | Subnet or NIC rules, priority |
| **Azure Firewall** | Managed, cloud-native, stateful firewall-as-a-service with built-in HA and scale. Central rules, FQDN filtering, threat-intelligence filtering. Tiers: Basic, Standard, **Premium (TLS inspection, IDPS, URL filtering)** | L3-L7 | Central, FQDN, outbound |
| **WAF** | Protects WEB apps from SQL injection, cross-site scripting, OWASP threats. Runs on Application Gateway or Front Door. Modes: **Detection** (log only), **Prevention** (block) | L7 (HTTP/S) | Web attacks |
| **DDoS (infrastructure)** | Default, free, automatic for all Azure services; no custom policies or analytics | L3/L4 | Basic |
| **DDoS Network Protection** | Paid (formerly Standard): adaptive tuning, attack analytics and telemetry, rapid response, cost protection; protects VNet public IPs. IP Protection is per-IP | L3/L4 | Floods, cost protection |
| **Azure Bastion** | RDP/SSH from the portal over TLS (443); VMs need NO public IP; deployed per VNet, works with peered VNets | n/a | No public IP |
| **JIT VM access** | Defender for Servers feature: opens RDP/SSH ports only for an approved time window | n/a | Time-limited ports |
| **VNet and subnets** | Core of network segmentation. Different VNets are ISOLATED by default; connect with peering, VPN or ExpressRoute | n/a | Isolation |

> [!WARNING]
> **TRAP:** DDoS Protection helps with floods; it does NOT stop SQL injection (that is WAF). Azure Firewall = general traffic; WAF = web attacks. Two rules at priority 100 Deny and 200 Allow for the same traffic = DENIED.

### 3.2 Key Vault, encryption and Azure governance links

| Topic | Facts |
|---|---|
| **Key Vault stores** | **Secrets, keys, certificates** (not VM snapshots, not NSG rules). Premium tier supports HSM-backed keys |
| **Access methods** | Azure RBAC (preferred), access policies (legacy), managed identities (no credentials) |
| **Key Vault roles** | Administrator (full) \| Reader (view properties) \| Contributor (manage vault, not data/policies) \| Secrets Officer (manage secrets) \| Crypto Officer (manage keys and use) \| Crypto User (use keys, not manage) |
| **Azure Storage encryption** | ON by default with Microsoft-managed keys; customer-managed keys in Key Vault are optional |
| **TDE** | Transparent Data Encryption: Azure SQL at rest |
| **Azure Disk Encryption** | VM disks (BitLocker or DM-Crypt) |

### 3.3 Microsoft Defender for Cloud (CNAPP)

Protects infrastructure and workloads across **Azure, AWS, GCP and on-premises**. Formerly Azure Security Center plus Azure Defender.

| Pillar | Meaning | Details |
|---|---|---|
| **CSPM** | Cloud Security Posture Management: find misconfigurations, improve posture | **Free foundational**: secure score, recommendations, asset inventory, MCSB. **Paid Defender CSPM**: attack path analysis, cloud security explorer, agentless scanning |
| **CWPP** | Cloud Workload Protection Platform: protect running workloads | Paid **Defender plans**: Servers, Storage, SQL, Containers, App Service, Key Vault, Resource Manager, DNS, Open-source relational DBs, Cosmos DB |
| **DevSecOps** | Security across the dev lifecycle | Connects GitHub, Azure DevOps and other DevOps environments |

| Term | Meaning |
|---|---|
| **Secure score** | Percentage measuring posture of Azure/multicloud RESOURCES; higher is better |
| **Microsoft Cloud Security Benchmark (MCSB)** | Default set of security guidelines driving recommendations (formerly Azure Security Benchmark) |
| **Policy definition vs initiative** | Definition = one rule. Initiative = a collection of policies |
| **JIT VM access, EDR integration** | Part of Defender for Servers (paid), NOT free CSPM |

### 3.4 SIEM, SOAR and Microsoft Sentinel

**SIEM** collects, correlates and analyses security data and raises alerts and incidents. **SOAR** takes alerts and runs automated, action-driven workflows. Sentinel is a **cloud-native SIEM + SOAR** on a Log Analytics workspace; open it in the Azure portal or the Defender portal.

| Stage | Component | Purpose |
|---|---|---|
| **1 COLLECT** | Data connectors | Bring in data from Microsoft and non-Microsoft sources (firewalls, AWS CloudTrail, Entra) |
|  | Watchlists | Static reference data for enrichment (VIP users, key assets) |
| **2 DETECT** | Analytics rules | Detect threats (including MITRE ATT&CK based) and create incidents; UEBA adds behaviour analytics |
|  | Workbooks | Dashboards that VISUALIZE data (Azure Monitor workbooks) |
| **3 INVESTIGATE** | Incidents, Hunting, Notebooks | Hunting = proactive KQL searches before alerts fire; Notebooks = Jupyter for deep analysis |
|  | Threat intelligence | Context that improves detection and investigation |
| **4 RESPOND** | Playbooks and automation rules | Playbooks = automated response built on **Azure Logic Apps** |

> [!TIP]
> **REMEMBER:** Workflow = Collect, Detect, Investigate, Respond. Sentinel works with Security Copilot (natural-language help).

### 3.5 Microsoft Defender XDR: the product family

**XDR = Extended Detection and Response.** Combines signals from endpoints, identities, email and apps into one view in the **Microsoft Defender portal** (security.microsoft.com).

| Product | Protects / does | Keyword and trap |
|---|---|---|
| **Defender for Endpoint** | Devices (laptops, phones, tablets, PCs; also servers). Prevent, detect, investigate, respond | Devices; isolate infected device |
| **Defender for Office 365** | Email, links, attachments, collaboration (Teams, SharePoint, OneDrive). P1: Safe Links, Safe Attachments, anti-phishing. **P2: Threat Explorer, Attack Simulation Training, AIR** | Email and phishing |
| **Defender for Identity** | **On-premises Active Directory** signals via sensors on domain controllers. Pass-the-hash, Golden Ticket, Kerberoasting, lateral movement | Domain controller sensors |
| **Entra ID Protection** | CLOUD identities: risky users and sign-ins (part of XDR picture) | Cloud identity risk |
| **Defender for Cloud Apps** | CASB for SaaS apps; shadow IT; visibility, data control, threat protection | SaaS and shadow IT |
| **Defender Vulnerability Management** | Finds vulnerable software, missing patches, misconfigurations; PRIORITISES by risk; continuous, works off-network | Weaknesses and fixes |
| **Defender Threat Intelligence** | Threat actor, IOC, IP, domain and malware context | Attacker context |
| **Security Exposure Management** | Unified view of posture and exposure across assets and external attack surface | Overall exposure |
| **Defender for Cloud** | Azure and multicloud INFRASTRUCTURE and workloads (CSPM and CWPP). Separate product from Cloud Apps | Infrastructure, not SaaS |

| XDR cross-product capability | Meaning |
|---|---|
| **Combined incidents queue** | Groups related alerts, events and assets into ONE incident (the attack story) |
| **Automatic response** | Products share signals; a bad file found on a device is removed from email everywhere |
| **Self-healing** | AI-powered actions return devices, identities and mailboxes to a secure state |
| **Automatic attack disruption** | Contains an attack in progress, such as isolating a device or disabling a compromised account |
| **Cross-product hunting** | Advanced hunting with KQL across raw data (about 30 days of data for endpoint and Office 365 per Microsoft Learn) |

**Defender portal:** single place to monitor, investigate and respond; brings together Defender XDR, Sentinel and Defender for Cloud. Roles include Security Reader, Security Operator, Security Administrator, Global Reader. Copilot turns natural language into KQL.

### 3.6 Defender for Endpoint in detail

| Capability | What it does | One-line memory |
|---|---|---|
| **Endpoint behavioral sensors** | Collect OS signals | Collect |
| **Cloud security analytics** | Turn signals into detections | Analyse |
| **Threat intelligence** | Recognise attacker tools and tactics | Know the enemy |
| **EDR** | Near-real-time attack detection, alerts, breach visibility, response actions (such as isolating a device) | Detect and respond |
| **AIR** | Automatically investigates alerts and remediates, reducing analyst workload | Investigate and fix automatically |
| **ASR** | Reduces the ways attackers enter or exploit devices: rules that block risky behaviour (Office creating child processes, credential theft from LSASS, executable content from email, suspicious scripts), plus network and web protection | Block risky actions BEFORE damage |
| **Next-generation protection** | Defender Antivirus: behaviour, heuristics, cloud-delivered, real-time | Antivirus |
| **Vulnerability Management** | Finds, prioritises, helps remediate vulnerabilities and misconfigurations | Find and fix weaknesses |
| **Secure Score for Devices** | Assesses device security and recommends improvements | Device score |
| **Defender Experts for Hunting / Threat Experts** | Managed human threat hunting | Humans hunting |
| **APIs, Intune and Defender for Cloud integration** | API Explorer tests API queries; Plans 1 and 2 exist | Integration |

### 3.7 Defender for Cloud Apps (CASB)

**CASB = Cloud Access Security Broker**: a gatekeeper between users and cloud services. **Four pillars:** Visibility, Compliance, Data security, Threat protection.

| Feature | What it does |
|---|---|
| **Cloud Discovery** | Finds cloud apps in use (from firewall/proxy logs and network traffic): **Identify, Assess (90+ risk indicators), Manage** |
| **Cloud app catalog** | Look up known apps; **sanction or unsanction** them |
| **Connectors (API)** | Pull data and activity from connected apps; govern files and apply labels |
| **Policies** | Detect risky behaviour, violations, suspicious activity; can block downloads to unmanaged devices, remove external collaborators |
| **Deployment modes** | **Log collection** (discovery), **API connectors** (visibility and governance), **Reverse proxy** (real-time session control such as blocking a download) |
| **SSPM** | SaaS Security Posture Management: app misconfigurations and recommendations (CIS and provider best practice); feeds Microsoft Secure Score |
| **App governance** | Controls OAuth-enabled apps and their permissions (app-to-app access) |
| **Advanced threat protection** | UEBA and Adaptive Access Control; correlates with Defender XDR |
| **AI agent protection** | Monitors Copilot Studio agents; detects prompt injection and unauthorised tool use |
| **Information protection** | Scans SaaS files for sensitive data; integrates with Purview labels and DLP |

### 3.8 Defender Threat Intelligence and Security Copilot

| Item | Meaning |
|---|---|
| **Defender TI** | Gathers and enriches data (DNS, WHOIS, malware) to analyse suspicious IPs, domains and hosts: triage, hunting, vulnerability prioritisation |
| **Threat analytics** | How tracked and emerging threats affect YOUR organization. Dashboard tiles: Latest threats, High-impact threats, Highest exposure |
| **Intel profiles / Intel explorer / Projects** | Profiles = curated threat actors and tools. Explorer = search by keyword, indicator or CVE. Projects = organise IOCs and investigation artifacts |
| **IOC / CVE** | IOC = indicator of compromise. CVE = ID of a known vulnerability |
| **Status note** | Microsoft Learn material states the STANDALONE Defender TI product was set to retire on August 1, 2026, with capabilities moving into Defender XDR and Sentinel. Learn the concepts; the exam tests ideas, not the retired SKU |
| **Security Copilot** | Generative AI assistant: natural-language prompts summarise incidents, suggest responses, write hunting queries, analyse scripts. Works standalone or embedded (Defender, Sentinel, Entra, Intune, Purview). Promptbooks and agents (phishing triage, threat intel briefing). It does NOT replace Sentinel or enforce policy |

### 3.9 Security scores: do not mix them up

| Score | Where | Measures |
|---|---|---|
| **Microsoft Secure Score** | Defender portal | Security posture of Microsoft 365 apps, identities, devices, apps (percentage and recommended actions) |
| **Azure secure score (Defender for Cloud secure score)** | Defender for Cloud | Security posture of Azure and multicloud resources (VMs, App Services, SQL...). Often called both the 'Azure' and the 'Defender' secure score: same thing |
| **Identity Secure Score** | Entra | Alignment of identity setup with best practice; ALL editions |
| **Secure Score for Devices** | Defender for Endpoint | Device security |
| **Compliance score** | Purview Compliance Manager | Progress on regulatory improvement actions (not a guarantee of compliance) |
| **Productivity Score** | Microsoft 365 | How people and technology work together; NOT security |

---

## Part 4: Microsoft compliance solutions (Purview, Priva, Trust)

*Exam weight 20-25%*

### 4.1 Trust, privacy and portals

| Item | Meaning |
|---|---|
| **Service Trust Portal (STP)** | Where MICROSOFT publishes audit reports (ISO, SOC), certifications, trust documents, compliance guides. Save to My Library. About Microsoft's cloud, not your tenant |
| **6 privacy principles** | **Control, Transparency, Security, Strong legal protections, No content-based targeting, Benefits to you** |
| **Microsoft Purview portal** | Home of compliance: Compliance Manager, information protection, DLP, retention, Insider Risk, eDiscovery, Audit, Data Map. Older address compliance.microsoft.com now leads to purview.microsoft.com |
| **Who can sign in** | Eligible Microsoft 365 customers with roles such as Global Administrator, Compliance Administrator, Compliance Data Administrator |
| **Purview vs Priva** | **Purview** = data governance, security, compliance. **Priva** = privacy management (personal data, consent, subject requests) |

| Priva solution | Purpose |
|---|---|
| **Subject Rights Requests** | Automates answering an individual's request for their personal data |
| **Privacy Risk Management** | Visualises personal data in Microsoft 365 (SharePoint, Teams, OneDrive), automates discovery, monitors trends and data transfers |
| **Consent Management, Privacy Assessments, Tracker Scanning** | Track consent, automate privacy assessments, detect trackers (preview features) |

### 4.2 Compliance Manager

| Term | Meaning |
|---|---|
| **Template** | Starting point mapped to a regulation or standard (GDPR, HIPAA, ISO 27001) |
| **Assessment** | Evaluation of YOUR organization against a template; made of controls |
| **Control** | A single requirement from the regulation |
| **Improvement action** | A specific task with implementation guidance and test status |
| **Control ownership** | **Microsoft-managed**, **shared**, **customer-managed**. (Not third-party or government controls) |
| **Compliance score** | Points from completed actions (Microsoft and customer). Shows PROGRESS. Even 100% does not prove legal compliance |

### 4.3 Information protection: classify, label, prevent leaks

| Classification type | How it recognises content |
|---|---|
| **Sensitive information type (SIT)** | PATTERNS, keywords, confidence (credit card, bank account, health IDs) |
| **Trainable classifier** | Machine learning from sample documents (contracts, resumes) |
| **Exact data match (EDM)** | Compares to a HASHED copy of your own data (customer records) |

| Tool | Use it to | Tell apart |
|---|---|---|
| **Content explorer** | See a snapshot of items with sensitivity or retention labels or SITs, and their LOCATION; authorized users can view content (access restricted) | WHAT and WHERE |
| **Activity explorer** | See activity on labeled content over time: label changes, copies to USB, etc. Does NOT show document text | WHAT HAPPENED |

| Feature | Key facts |
|---|---|
| **Sensitivity labels** | **Classify AND protect**: encryption, content markings (watermark, header, footer), access control. Customisable (Public, Confidential...), **persistent** metadata that travels with the file (clear text, so other tools can read it). Apply to files, emails and containers (Teams, SharePoint sites, M365 groups). Auto-labeling can suggest or apply. **Not effective until PUBLISHED with a sensitivity label policy** |
| **Label policies** | Choose which users and groups get the labels; require justification to downgrade; enforce mandatory labeling |
| **Labels cannot** | Stop screenshots or manual sharing; encrypt unsupported file types; change formatting beyond markings |
| **DLP** | **Monitor, Detect, Prevent**. Locations: Exchange, SharePoint, OneDrive, Teams chat and channels, endpoint devices (Windows 10/11, macOS). Actions: policy tips, **block with override and business justification**, quarantine, audit/alert |
| **Endpoint DLP** | Audit and block: copy to USB, printing, unallowed apps, unallowed cloud upload |
| **Adaptive Protection** | Insider Risk Management risk level automatically drives an auto-assigned DLP policy |

> [!TIP]
> **REMEMBER:** Sensitivity label = lock (protect). Retention label = timer (keep or delete). DLP = guard (prevent sharing). Label vs DLP: label protects the file itself; DLP controls sharing or movement of sensitive data.

### 4.4 Data lifecycle and records management

| Item | Meaning | Applies to |
|---|---|---|
| **Retention policy** | Keep and/or delete content for a period | LOCATIONS (all mailboxes, sites). Settings do not follow an item that moves out |
| **Retention label** | Retention settings on a specific item; travels with it; can trigger **disposition review** at end of period | INDIVIDUAL items |
| **Retention label policy** | Publishes retention labels to locations | Publishing |
| **Record** | Label marks item as a record: locked against edit and deletion (can be unlocked when permitted) | Official content |
| **Regulatory record** | STRICTEST: nobody, not even a Global Administrator, can remove protection or shorten retention | Legal or regulatory |

**Data lifecycle management** = retain what is needed, delete what is not. **Records management** = official records with proof of disposition. Use retention policies (not eDiscovery holds) for long-term preservation.

### 4.5 People and communication risk

| Solution | Purpose | Trigger words |
|---|---|---|
| **Insider Risk Management** | Detects risky activity by internal users (data theft, leaks, IP theft, fraud) using policy templates and signals including HR data. Names can be **pseudonymised**. Workflow **PATIA**: Policies, Alerts, Triage, Investigate, Action | Departing employee, copying to USB, HR signal |
| **Communication compliance** | Scans text and images in Teams, Exchange, Viva Engage and some third-party channels for inappropriate content; reviewers handle flagged items | Harassment, profanity, messages |
| **Information barriers** | RESTRICTS communication and collaboration between defined groups (for example Teams chat) | Conflict of interest, prevent chat |
| **Priva Subject Rights Requests** | Answers individuals' personal-data requests | Data subject request |

### 4.6 eDiscovery and Audit

| Tool | What it does | Detail |
|---|---|---|
| **Content search** | Search Exchange, SharePoint, OneDrive, Teams, M365 Groups, Viva Engage. Needs eDiscovery Manager role | Searches email BODY too (see Part 8) |
| **eDiscovery (Standard)** | Cases, searches, holds, export; case managers | Basic legal investigations |
| **eDiscovery (Premium)** | Custodians, legal hold notifications, **review sets**, analytics, near-duplicate detection, ML relevance | Advanced legal cases |
| **Holds** | Preserve content in mailboxes, OneDrive, Teams, groups. Infinite, query-based or date-based. Take up to 24 hours. Prevent deletion, do not restrict access | Not for long-term (use retention) |
| **Audit (Standard)** | Logs who did what and when; on by default; default retention **180 days** | Investigate activity |
| **Audit (Premium)** | Longer retention (**1 year default**, up to 10 years with add-on) and **intelligent insights** such as MailItemsAccessed for forensics | Possible breaches |

> [!TIP]
> **REMEMBER:** Legal case needing custodians and review sets = eDiscovery PREMIUM. 'Who deleted the file?' = AUDIT. eDiscovery Standard is not the tool for investigating who accessed mailboxes.

### 4.7 Data governance and Azure resource governance

| Item | Meaning |
|---|---|
| **Purview Data Map** | Scans data sources, classifies data, tracks lineage |
| **Unified Catalog** | Find, understand and govern data; governance domains organise data, glossary terms add business context, OKRs track data governance goals |
| **Azure Policy** | Rules for HOW Azure resources are configured (allowed regions, tags, diagnostic logs); evaluates compliance at scale. 'Rules for the rooms' |
| **Azure RBAC** | WHO can access resources and what they can do. 'Who can enter the room' |
| **Resource locks** | Protect against accidental deletion or change; apply to subscription, resource group or resource; inherited downwards; override even Owner permissions |

| Permission | CanNotDelete lock | ReadOnly lock |
|---|---|---|
| **Read** | Yes | Yes |
| **Modify** | Yes | No |
| **Delete** | No | No |

> [!TIP]
> **REMEMBER:** Stop deletion but keep editing = CanNotDelete. Both locks present = the MOST RESTRICTIVE (ReadOnly) applies. To delete a locked resource you must remove the lock first. Azure Policy and Purview labels work at different layers (infrastructure vs content); neither 'overrides' the other.

---

## Part 5: Don't confuse these: the pairs that cost marks

*Learn the right-hand column; it is the sentence that decides the question*

| Pair | How to tell them apart |
|---|---|
| **Authentication vs authorization** | Who you are vs what you can do. Signed in but denied = authorization |
| **Encryption vs hashing** | Reversible with a key vs one-way with no key |
| **Data residency vs sovereignty** | WHERE stored vs WHOSE LAWS apply |
| **Brute force vs password spray** | Many passwords, one account vs few passwords, many accounts |
| **Entra roles vs Azure RBAC** | Directory objects vs Azure resources. Global Admin is not an Azure Owner |
| **Entra registered vs joined vs hybrid** | Personal BYOD \| cloud-joined, org account \| on-premises AD AND Entra |
| **System- vs user-assigned managed identity** | Lives and dies with ONE resource \| standalone and shareable |
| **Service principal vs managed identity** | App identity you manage secrets for \| Azure-managed, no secrets |
| **Agent blueprint vs agent identity** | Reusable template \| one instance made from it |
| **Attended vs unattended agent** | Acts on behalf of a user \| acts on its own |
| **PHS vs PTA vs federation** | Hash synced to cloud \| password checked on-premises by agents \| on-premises AD FS authenticates |
| **Connect Sync vs Cloud Sync** | Heavier, older \| lightweight cloud provisioning agent, recommended for new |
| **B2B collaboration vs direct connect vs CIAM** | Guest added to YOUR directory \| Teams shared channels, no guest \| customer sign-up for your app |
| **Entitlement mgmt vs access reviews vs PIM vs lifecycle** | Bundle and request \| periodic recertification \| JIT privileged roles \| joiner-mover-leaver automation |
| **Access reviews vs Permissions Management** | Manual, periodic, Entra only \| continuous, multicloud, unused permissions |
| **ID Protection vs Defender for Identity** | Cloud sign-in and user risk \| on-premises AD attacks via domain controller sensors |
| **User risk vs sign-in risk** | Account compromised (leaked credentials) \| this sign-in suspicious (anonymous IP, atypical travel) |
| **Conditional Access vs Intune compliance** | Decides access using signals \| defines what 'compliant device' means |
| **NSG vs Azure Firewall vs WAF** | Simple L3/L4 filter on subnet/NIC \| central stateful, FQDN, threat intel \| L7 web attacks |
| **DDoS vs WAF** | Floods at L3/L4 \| SQL injection and XSS at L7 |
| **Bastion vs JIT VM access** | Browser RDP/SSH, no public IP \| temporarily opens ports |
| **Defender for Cloud vs Defender for Cloud Apps** | Azure, AWS, GCP infrastructure and workloads \| SaaS apps and shadow IT (CASB) |
| **CSPM vs CWPP** | Posture and misconfiguration (secure score) \| protecting running workloads (Defender plans) |
| **SIEM vs SOAR** | Collect, correlate, detect \| automate response (playbooks) |
| **Playbooks vs workbooks vs hunting vs analytics rules** | Automate \| visualise \| proactive KQL search \| detect and create incidents |
| **EDR vs AIR vs ASR** | Detect and respond \| auto-investigate and remediate \| block risky behaviour up front |
| **Vulnerability Mgmt vs Threat Intelligence** | Your device weaknesses, prioritise patching \| attacker, IOC, IP and domain context |
| **Safe Links vs Safe Attachments** | Checks URL at click time \| sandboxes attachment before delivery |
| **Microsoft Secure Score vs Azure secure score vs compliance score** | Microsoft 365 posture \| Azure resource posture \| regulatory progress (Purview) |
| **Compliance Manager vs Service Trust Portal** | YOUR assessment and score \| MICROSOFT's audit reports |
| **Content explorer vs Activity explorer** | What and where (and view content) \| what happened (label changes, USB) |
| **Sensitivity label vs DLP vs retention** | Protect the file \| prevent sharing \| keep or delete |
| **Retention policy vs retention label** | Locations, does not follow the item \| individual item, travels, can disposition review |
| **Record vs regulatory record** | Locked, can be unlocked \| nobody can remove, not even Global Admin |
| **Insider Risk vs Communication compliance vs Info barriers** | Risky user ACTIVITY \| inappropriate MESSAGES \| BLOCK communication between groups |
| **Content search vs eDiscovery Standard vs Premium** | Search only \| cases and holds \| custodians, review sets, near-duplicate |
| **eDiscovery vs Audit** | Legal search, hold, export \| who did what and when |
| **Audit Standard vs Premium** | 180 days, default on \| 1 year default, up to 10, intelligent insights |
| **Azure Policy vs RBAC vs locks** | How resources are configured \| who can do what \| prevent delete/modify |
| **CanNotDelete vs ReadOnly** | Modify allowed, delete blocked \| modify and delete both blocked |
| **Purview vs Priva** | Data governance, security, compliance \| privacy management |
| **Purview portal vs Defender portal vs Entra center vs M365 admin center** | Compliance \| security operations and XDR \| identity \| tenant settings (NOT compliance) |

---

## Part 6: Keyword to answer: the last-night sheet

*Cover the right-hand column and test yourself*

| Keyword | Answer | Keyword | Answer |
|---|---|---|---|
| Compliance portal | Microsoft Purview | Data leakage, block sharing | DLP |
| Classify and encrypt a document | Sensitivity label | Keep or delete after N years | Retention policy or label |
| Cannot be altered or removed by anyone | Regulatory record | Investigate user activity, who did what | Audit (Premium) |
| Assign custodians, review sets | eDiscovery Premium | Search mailboxes and sites | Content search |
| Prevent two groups chatting | Information barriers | Harassment in Teams messages | Communication compliance |
| Departing employee copies files | Insider Risk Management | Respond to a person's data request | Priva Subject Rights |
| Microsoft's audit reports | Service Trust Portal | Compliance score, assessments | Compliance Manager |
| Scan, classify, lineage of data | Purview Data Map | Bundle resources, request, expire | Entitlement management |
| Admin access only when needed | PIM | Check who still needs access | Access reviews |
| Joiner, mover, leaver automation | Lifecycle workflows | Unused permissions in AWS and Azure | Permissions Management |
| Risky user or risky sign-in | Entra ID Protection | If-then access policy | Conditional Access |
| Verify a diploma or credential | Verified ID | Internal app without VPN | Entra Private Access |
| Web filtering, SaaS access | Entra Internet Access | Customer sign-up for my app | CIAM / External tenant |
| Partner guest in my directory | B2B collaboration | Teams shared channel, no guest | B2B direct connect |
| App, service, container identity | Workload ID | Azure resource identity, no secrets | Managed identity |
| App identity you rotate secrets for | Service principal | Reusable AI agent template | Agent identity blueprint |
| Hybrid sync, lightweight agent | Entra Cloud Sync | Automated provisioning standard | SCIM |
| Hash of the hash synced | Password hash sync | Validate on-premises, no AD FS | Pass-through auth |
| Personal / BYOD device | Entra registered | Bootstrap passwordless for new hire | Temporary Access Pass |
| Phishing-resistant | FIDO2, WHfB, CBA | Cloud password change back to AD | Password writeback |
| Block Office child processes | ASR | Auto-investigate and fix | AIR |
| Isolate infected device | Defender for Endpoint | Vulnerable software, missing patches | Vulnerability Management |
| Domain controller, Golden Ticket | Defender for Identity | Phishing email, links | Defender for Office 365 |
| Re-check URL at click | Safe Links | Simulated phishing | Attack Simulation (Office 365 P2) |
| Shadow IT, SaaS discovery | Defender for Cloud Apps | SaaS misconfiguration | SSPM |
| OAuth app permissions | App governance | Real-time session control | Reverse proxy mode |
| Threat actor, IOC context | Defender Threat Intelligence | Group alerts into one incident | Defender XDR |
| Overall exposure, attack surface | Security Exposure Management | AI summaries, natural-language KQL | Security Copilot |
| Azure + AWS + GCP posture | Defender for Cloud | Secure score for Azure resources | Defender for Cloud |
| Attack path analysis | Defender CSPM (paid) | SIEM + SOAR | Microsoft Sentinel |
| Automate response | Playbooks (Logic Apps) | Visualise security data | Workbooks |
| Proactively search with KQL | Hunting | Web attacks SQLi, XSS | WAF |
| Volumetric flood | DDoS Protection | RDP/SSH, no public IP | Azure Bastion |
| Central FQDN filtering | Azure Firewall | Subnet or NIC rules, priority | NSG |
| Secrets, keys, certificates | Key Vault | Azure SQL at rest | TDE |
| Prevent accidental delete | CanNotDelete lock | Block modify and delete | ReadOnly lock |
| Allowed regions, required tags | Azure Policy | Who can do what in Azure | Azure RBAC |
| Create resources, cannot assign roles | Contributor | Sign a signature / verify it | Private key / Public key |
| Ransomware locks files | Availability | WHERE data is stored / WHOSE law | Residency / Sovereignty |

---

## Part 7: Mnemonics and quick orderings

*Short phrases that stick*

| Topic | Memory aid |
|---|---|
| **Always the customer** | **DDA**: Data, Devices, Accounts (and people) |
| **Defense in depth** | **P-I-P-N-C-A-D**: Physical, Identity, Perimeter, Network, Compute, Application, Data |
| **Zero Trust principles** | **V-L-A**: Verify explicitly, Least privilege, Assume breach |
| **Authentication factors** | Know, Have, Are |
| **SSPR methods** | **AEPS**: App, Email, Phone, Security questions |
| **Phishing-resistant** | **F-W-C**: FIDO2, Windows Hello, Certificate |
| **Sentinel flow** | **Collect, Detect, Investigate, Respond** (Ingestion, Analysis, Response) |
| **Sentinel parts by role** | Connectors and watchlists = data \| workbooks, notebooks, hunting = analysis \| playbooks, threat intel = response |
| **Defender products** | Endpoint = Equipment \| Office 365 = Email \| Identity = ID / on-premises AD \| Cloud Apps = SaaS \| Cloud = Infrastructure |
| **Defender for Cloud pillars** | CSPM = Posture, CWPP = Workloads, DevSecOps = Pipelines |
| **CASB four pillars** | Visibility, Compliance, Data security, Threat protection |
| **Cloud Apps discovery** | Identify, Assess, Manage |
| **Insider risk workflow** | **PATIA**: Policies, Alerts, Triage, Investigate, Action |
| **DLP workflow** | Monitor, Detect, Prevent |
| **eDiscovery workflow** | Escalate, Search, Evaluate, Act |
| **Security vs retention labels** | Security labels PROTECT (lock). Retention labels PRESERVE (timer) |
| **Privacy principles** | Control, Transparency, Security, Strong legal protections, No content-based targeting, Benefits to you |
| **Three score families** | **A-D-C**: Azure (resources), Defender portal (Microsoft 365), Compliance (regulations). Assess, Defend, Comply |
| **Role names in Purview** | Purview Admin governs, Security Admin protects, Compliance Admin ensures |
| **Entitlement vs PIM vs reviews** | Bundle \| Privileged \| Periodic check |
| **Eligible vs active (PIM)** | Eligible = CAN activate. Active = HAS access |
| **Lock precedence** | Lowest NSG number first; most restrictive lock wins |
| **Key sign/verify** | Private = Sign. Public = Verify |

---

> **FINAL TIP:** Unofficial study notes compiled from Microsoft Learn concepts; not affiliated with or endorsed by Microsoft. The real exam may word things differently and Microsoft updates product names often, so test yourself on the 'what does it do' idea, not just the name.
