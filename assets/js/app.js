/**
 * SOC Triage Dashboard — app.js
 * ---------------------------------------------------------------
 * Fully client-side incident triage dashboard:
 *  - Data loading (fetch over HTTP, embedded JSON fallback for file://)
 *  - State management persisted to localStorage
 *  - Filtering, sorting, KPI computation
 *  - Chart.js visualizations
 *  - Investigation drawer (raw log, playbook checklist, analyst notes)
 *  - JSON / CSV export of the filtered view
 *  - Thai / English UI toggle
 *
 * Security notes:
 *  - All dynamic values are HTML-escaped before insertion (raw logs contain
 *    attacker-controlled payloads such as SQLi / traversal strings).
 *  - CSV export neutralises spreadsheet formula injection (=, +, -, @ ...).
 */
(function () {
  'use strict';

  /* ================================================================
   * Constants
   * ================================================================ */
  const STORAGE_KEY = 'socdash.state.v1';
  const DATA_URL = 'assets/data/incidents.json';
  const STATUSES = ['Open', 'Investigating', 'Contained', 'Resolved'];
  const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
  const SEVERITY_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  const STATUS_RANK = { Open: 1, Investigating: 2, Contained: 3, Resolved: 4 };
  const HOUR_MS = 3600 * 1000;
  const DAY_MS = 24 * HOUR_MS;

  const SEVERITY_COLORS = {
    Critical: '#ef4444',
    High: '#f97316',
    Medium: '#f59e0b',
    Low: '#10b981'
  };

  const SEVERITY_BADGE = {
    Critical: 'bg-red-500/15 text-red-300 ring-red-500/40',
    High: 'bg-orange-500/15 text-orange-300 ring-orange-500/40',
    Medium: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
    Low: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
  };

  const SEVERITY_DOT = {
    Critical: 'bg-red-500',
    High: 'bg-orange-500',
    Medium: 'bg-amber-500',
    Low: 'bg-emerald-500'
  };

  const STATUS_STYLE = {
    Open: 'border-red-500/40 bg-red-500/10 text-red-300',
    Investigating: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
    Contained: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
    Resolved: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
  };

  /* ================================================================
   * i18n dictionary
   * Technical terms (severity, status, MITRE, IPs) intentionally stay
   * in English in both languages, matching real-world SOC practice.
   * ================================================================ */
  const I18N = {
    en: {
      appTitle: 'SOC Triage Dashboard',
      appSubtitle: 'Incident Response & Security Operations Center',
      simulateAlert: 'Simulate Alert',
      resetDemo: 'Reset Demo Data',
      toastSimulated: 'New {severity} alert received: {id}',
      pivotFilter: 'Filter in queue',
      threatIntel: 'Threat Intel',
      dsLive: 'Live data · fetch()',
      dsEmbedded: 'Embedded fallback data',
      kpiTotal: 'Total Incidents (24h)',
      kpiTotalSub: '{n} unique assets affected',
      kpiCritHigh: 'Critical / High Alerts',
      kpiCritHighSub: '{n} still unresolved',
      kpiActive: 'Active Investigations',
      kpiActiveSub: '{open} open · {contained} contained',
      kpiMttr: 'MTTR / Resolved',
      kpiMttrSub: 'Mean time to resolve across {n} incidents',
      kpiMttrNone: 'No resolved incidents yet',
      chartSeverity: 'Severity Breakdown',
      chartVolume: 'Alert Volume — Last 24 Hours',
      chartFilteredHint: 'Reflects current filters',
      chartAlerts: 'Alerts',
      triageTitle: 'Incident Triage Queue',
      searchLabel: 'Search',
      searchPh: 'Search IP, asset, alert title, MITRE ID…',
      allSeverities: 'All severities',
      allStatuses: 'All statuses',
      clearFilters: 'Clear',
      exportJson: 'Export JSON',
      exportCsv: 'Export CSV',
      showing: 'Showing {n} of {total} incidents',
      colId: 'Incident ID',
      colTime: 'Timestamp',
      colTitle: 'Alert Title',
      colMitre: 'MITRE ATT&CK',
      colSrc: 'Source IP',
      colAsset: 'Affected Asset',
      colSeverity: 'Severity',
      colStatus: 'Status',
      loading: 'Loading incidents…',
      noResults: 'No incidents match the current filters.',
      footer: 'Demo data only — IPs use RFC 5737 documentation ranges. State is stored locally in your browser.',
      drawerTitle: 'Incident Investigation',
      close: 'Close',
      overview: 'Overview',
      fDetected: 'Detected',
      fResolved: 'Resolved at',
      fRule: 'Wazuh Rule',
      fLevel: 'Rule level',
      fSrc: 'Source IP',
      fDst: 'Destination',
      fAsset: 'Affected asset',
      fAgent: 'Reporting agent',
      fTactic: 'MITRE tactic',
      fTechnique: 'MITRE technique',
      fGroups: 'Rule groups',
      fTimeOpen: 'Time open',
      caseBrief: 'Week 6 Incident Card',
      caseEvidence: 'Evidence and assessment',
      caseSource: 'Evidence source',
      casePath: 'Affected file / path',
      caseChange: 'Observed change',
      caseAlertDetails: 'Alert details',
      caseAssessment: 'Analyst conclusion',
      caseContainment: 'Containment',
      caseRecovery: 'Recovery',
      caseVerification: 'Verification',
      viewMitre: 'View on MITRE ATT&CK ↗',
      playbook: 'Response Playbook',
      playbookProgress: '{done}/{total} steps completed',
      phase_containment: 'Containment',
      phase_eradication: 'Eradication',
      phase_recovery: 'Recovery',
      notes: 'Analyst Notes',
      notesPh: 'Findings, IOCs, actions taken, hand-off notes…',
      notesHint: 'Auto-saved to this browser (localStorage).',
      notesSaving: 'Saving…',
      notesSaved: 'Saved at {time}',
      rawLog: 'Raw Log (JSON)',
      copy: 'Copy',
      copied: 'Copied!',
      copyFailed: 'Copy failed',
      toastStatus: '{id} status → {status}',
      toastExported: 'Exported {n} incidents as {fmt}',
      toastNothing: 'Nothing to export — the filtered list is empty.',
      toastReset: 'Demo data has been reset.',
      toastFallback: 'Running from file:// or fetch failed — using embedded data.',
      toastLoadError: 'Failed to load incident data.',
      confirmReset: 'Reset all statuses, playbook progress and analyst notes to the original demo data?',
      unitD: 'd',
      unitH: 'h',
      unitM: 'm',
      navCmd: 'Command',
      navOverview: 'Overview',
      navIncidents: 'Incidents',
      navAiGroup: 'AI Team',
      navAgents: 'Agent Team',
      navAssistant: 'AI Assistant',
      navPlaybooks: 'Playbooks',
      navSurface: 'Attack Surface',
      navNetwork: 'Network',
      navEndpoints: 'Endpoints',
      scanNow: 'Scan Now',
      injectScenario: 'Inject Scenario',
      resetShort: 'Reset',
      overviewTitle: 'Security Operations Overview',
      overviewSub: '24h telemetry summary, risk breakdown & AI team status — click any KPI card to filter the queue',
      overviewTopTitle: 'Recent Critical / High Alerts',
      viewAllQueue: 'View full queue →',
      overviewAgentTitle: 'AI Team & Playbooks',
      openAiChat: 'Open AI Assistant →',
      agentsTitle: 'Autonomous SOC Agent Team',
      agentsSub: '4 specialized local agents operating in Read-Only + Human-in-the-Loop mode',
      assistantTitle: 'AI Incident Assistant',
      assistantSub: '0–100 risk scoring, attack-chain reconstruction, playbook guidance & guarded actions',
      agentOfflineBadge: 'Data stays in browser',
      agentContextTitle: 'Live Context',
      agentCmdsTitle: 'Sample Commands',
      pbPageTitle: 'Response Playbooks',
      pbPageSub: 'Step-by-step checklists for common scenarios. Track progress and copy CLI verification commands.',
      pbNoAutoBadge: 'No automatic command execution',
      pbSafetyTitle: 'These playbooks are operator guidance — not automated remediation',
      pbSafetyDesc: 'OracleSOC never kills processes, edits firewall rules, or deletes files on its own. Verify every command before running.',
      netTitle: 'Network Surface & Source IPs',
      netSub: 'Observed source IPs, internal/external classification & Threat Intel links',
      netScope: 'Scope',
      netAlerts: 'Alerts',
      netAction: 'Action',
      epTitle: 'Monitored Endpoints & Assets',
      epSub: 'Per-host risk summary with one-click queue filtering and AI attack-chain tracing'
    },
    th: {
      appTitle: 'แดชบอร์ดคัดกรองเหตุการณ์ SOC',
      appSubtitle: 'ระบบตอบสนองเหตุการณ์ความมั่นคงปลอดภัยไซเบอร์ (Incident Response)',
      simulateAlert: 'จำลองแจ้งเตือน',
      resetDemo: 'รีเซ็ตข้อมูลตัวอย่าง',
      toastSimulated: 'ได้รับแจ้งเตือน {severity} ใหม่: {id}',
      pivotFilter: 'กรองดูในคิว',
      threatIntel: 'เช็ก Threat Intel',
      dsLive: 'ข้อมูลจากไฟล์ JSON · fetch()',
      dsEmbedded: 'ข้อมูลสำรองที่ฝังในหน้าเว็บ',
      kpiTotal: 'เหตุการณ์ทั้งหมด (24 ชม.)',
      kpiTotalSub: 'กระทบทรัพย์สิน {n} รายการ',
      kpiCritHigh: 'แจ้งเตือน Critical / High',
      kpiCritHighSub: 'ยังไม่ได้แก้ไข {n} รายการ',
      kpiActive: 'กำลังสอบสวน (Investigating)',
      kpiActiveSub: 'เปิดอยู่ {open} · ควบคุมแล้ว {contained}',
      kpiMttr: 'MTTR / แก้ไขแล้ว',
      kpiMttrSub: 'เวลาเฉลี่ยในการแก้ไขจาก {n} เหตุการณ์',
      kpiMttrNone: 'ยังไม่มีเหตุการณ์ที่แก้ไขแล้ว',
      chartSeverity: 'สัดส่วนตามระดับความรุนแรง',
      chartVolume: 'ปริมาณแจ้งเตือน — 24 ชั่วโมงล่าสุด',
      chartFilteredHint: 'แสดงผลตามตัวกรองปัจจุบัน',
      chartAlerts: 'แจ้งเตือน',
      triageTitle: 'คิวคัดกรองเหตุการณ์ (Triage Queue)',
      searchLabel: 'ค้นหา',
      searchPh: 'ค้นหา IP, ชื่อเครื่อง, ชื่อแจ้งเตือน, MITRE ID…',
      allSeverities: 'ทุกระดับความรุนแรง',
      allStatuses: 'ทุกสถานะ',
      clearFilters: 'ล้างตัวกรอง',
      exportJson: 'ส่งออก JSON',
      exportCsv: 'ส่งออก CSV',
      showing: 'แสดง {n} จาก {total} เหตุการณ์',
      colId: 'รหัสเหตุการณ์',
      colTime: 'เวลา',
      colTitle: 'ชื่อแจ้งเตือน',
      colMitre: 'MITRE ATT&CK',
      colSrc: 'IP ต้นทาง',
      colAsset: 'เครื่องที่ได้รับผลกระทบ',
      colSeverity: 'ความรุนแรง',
      colStatus: 'สถานะ',
      loading: 'กำลังโหลดข้อมูลเหตุการณ์…',
      noResults: 'ไม่พบเหตุการณ์ที่ตรงกับตัวกรอง',
      footer: 'ข้อมูลจำลองเพื่อการสาธิตเท่านั้น — IP ใช้ช่วงสำหรับเอกสาร (RFC 5737) และสถานะทั้งหมดถูกเก็บไว้ในเบราว์เซอร์ของคุณ',
      drawerTitle: 'การสอบสวนเหตุการณ์',
      close: 'ปิด',
      overview: 'ภาพรวม',
      fDetected: 'ตรวจพบเมื่อ',
      fResolved: 'แก้ไขเสร็จเมื่อ',
      fRule: 'Wazuh Rule',
      fLevel: 'ระดับของกฎ',
      fSrc: 'IP ต้นทาง',
      fDst: 'ปลายทาง',
      fAsset: 'เครื่องที่ได้รับผลกระทบ',
      fAgent: 'Agent ที่รายงาน',
      fTactic: 'MITRE Tactic',
      fTechnique: 'MITRE Technique',
      fGroups: 'กลุ่มของกฎ',
      fTimeOpen: 'ระยะเวลาที่เปิดอยู่',
      caseBrief: 'Incident Card งานสัปดาห์ที่ 6',
      caseEvidence: 'หลักฐานและข้อสรุป',
      caseSource: 'แหล่งที่มาของหลักฐาน',
      casePath: 'ไฟล์หรือพาธที่ได้รับผลกระทบ',
      caseChange: 'ลักษณะการเปลี่ยนแปลง',
      caseAlertDetails: 'รายละเอียด Alert (Wazuh Rule / Description)',
      caseAssessment: 'ข้อสรุปของผู้วิเคราะห์',
      caseContainment: 'การจำกัดผลกระทบ',
      caseRecovery: 'การกู้คืน',
      caseVerification: 'การยืนยันผล',
      viewMitre: 'ดูบน MITRE ATT&CK ↗',
      playbook: 'แผนการตอบสนอง (Playbook)',
      playbookProgress: 'ดำเนินการแล้ว {done}/{total} ขั้นตอน',
      phase_containment: 'การควบคุม (Containment)',
      phase_eradication: 'การกำจัด (Eradication)',
      phase_recovery: 'การกู้คืน (Recovery)',
      notes: 'บันทึกของนักวิเคราะห์',
      notesPh: 'ผลการตรวจสอบ, IOC, สิ่งที่ดำเนินการแล้ว, ข้อมูลส่งต่อกะ…',
      notesHint: 'บันทึกอัตโนมัติในเบราว์เซอร์นี้ (localStorage)',
      notesSaving: 'กำลังบันทึก…',
      notesSaved: 'บันทึกแล้วเมื่อ {time}',
      rawLog: 'Raw Log (JSON)',
      copy: 'คัดลอก',
      copied: 'คัดลอกแล้ว!',
      copyFailed: 'คัดลอกไม่สำเร็จ',
      toastStatus: '{id} เปลี่ยนสถานะเป็น {status}',
      toastExported: 'ส่งออก {n} เหตุการณ์เป็นไฟล์ {fmt} แล้ว',
      toastNothing: 'ไม่มีข้อมูลให้ส่งออก — ผลการกรองว่างเปล่า',
      toastReset: 'รีเซ็ตข้อมูลตัวอย่างเรียบร้อยแล้ว',
      toastFallback: 'เปิดผ่าน file:// หรือ fetch ล้มเหลว — ใช้ข้อมูลสำรองที่ฝังไว้',
      toastLoadError: 'ไม่สามารถโหลดข้อมูลเหตุการณ์ได้',
      confirmReset: 'ต้องการรีเซ็ตสถานะ ความคืบหน้า Playbook และบันทึกของนักวิเคราะห์ทั้งหมดกลับเป็นข้อมูลตัวอย่างเริ่มต้นหรือไม่?',
      unitD: 'วัน',
      unitH: 'ชม.',
      unitM: 'นาที',
      navCmd: 'ศูนย์บัญชาการ',
      navOverview: 'ภาพรวม',
      navIncidents: 'คิวเหตุการณ์',
      navAiGroup: 'ทีมปัญญาประดิษฐ์',
      navAgents: 'ทีมเอเจนต์',
      navAssistant: 'ผู้ช่วย AI',
      navPlaybooks: 'แผนรับมือ',
      navSurface: 'พื้นผิวเครื่อง',
      navNetwork: 'เครือข่าย',
      navEndpoints: 'ปลายทาง',
      scanNow: 'สแกนตอนนี้',
      injectScenario: 'ฉีดสถานการณ์จำลอง',
      resetShort: 'รีเซ็ต',
      overviewTitle: 'ภาพรวมศูนย์ปฏิบัติการความปลอดภัย',
      overviewSub: 'สรุปสถานการณ์ 24 ชั่วโมงล่าสุด กราฟความเสี่ยง และสถานะทีมเอเจนต์ — คลิกการ์ด KPI เพื่อกรองคิวเหตุการณ์',
      overviewTopTitle: 'เหตุการณ์วิกฤต/เร่งด่วนล่าสุด',
      viewAllQueue: 'ดูคิวทั้งหมด →',
      overviewAgentTitle: 'สถานะทีม AI & แผนรับมือ',
      openAiChat: 'เปิดผู้ช่วย AI →',
      agentsTitle: 'ทีมเอเจนต์ปัญญาประดิษฐ์',
      agentsSub: 'เอเจนต์เฉพาะทาง 4 ตัวที่ทำงานร่วมกันในเบราว์เซอร์แบบ Read-Only + Human-in-the-Loop',
      assistantTitle: 'ผู้ช่วย AI วิเคราะห์เหตุการณ์',
      assistantSub: 'วิเคราะห์ความเสี่ยง 0–100, ไล่ Attack Chain, แนะนำ Playbook และสั่งเปลี่ยนสถานะ/กรองตารางได้ทันที',
      agentOfflineBadge: 'ไม่ส่งข้อมูลออกนอกเครื่อง',
      agentContextTitle: 'บริบทปัจจุบัน',
      agentCmdsTitle: 'ตัวอย่างคำสั่ง',
      pbPageTitle: 'แผนรับมือ',
      pbPageSub: 'รายการตรวจสอบทีละขั้นสำหรับสถานการณ์ที่พบบ่อย ติ๊กเพื่อติดตามความคืบหน้าได้ และคัดลอกคำสั่งไปตรวจสอบเองได้',
      pbNoAutoBadge: 'ระบบไม่รันคำสั่งอัตโนมัติ',
      pbSafetyTitle: 'แผนเหล่านี้เป็นคำแนะนำสำหรับผู้ปฏิบัติงาน ไม่ใช่การลงมืออัตโนมัติ',
      pbSafetyDesc: 'OracleSOC ไม่สั่งหยุดโพรเซส ไม่แก้ไฟร์วอลล์ และไม่ลบไฟล์ใด ๆ ให้เอง ทุกคำสั่งมีไว้ให้ตรวจสอบก่อนใช้ และบางคำสั่งต้องใช้สิทธิ์ผู้ดูแลเครื่อง',
      netTitle: 'พื้นผิวเครือข่าย & IP ที่พบ',
      netSub: 'สรุป IP ต้นทาง-ปลายทาง โปรโตคอล และลิงก์เช็กชื่อเสียงบน Threat Intel',
      netScope: 'ประเภท',
      netAlerts: 'จำนวน Alert',
      netAction: 'การจัดการ',
      epTitle: 'เครื่องปลายทางและทรัพย์สินที่เฝ้าระวัง',
      epSub: 'ดูสถานะความเสี่ยงรายเครื่อง และกดไล่ Attack Chain ของแต่ละเครื่องได้ทันที'
    }
  };

  /* ================================================================
   * Incident Response playbooks (NIST SP 800-61 style phases)
   * ================================================================ */
  const PLAYBOOKS = {
    brute_force: {
      name: 'Brute Force / Password Attack',
      containment: [
        { en: 'Block the source IP at the perimeter firewall / WAF', th: 'บล็อก IP ต้นทางที่ไฟร์วอลล์ขอบเครือข่าย / WAF' },
        { en: 'Temporarily lock the targeted user accounts', th: 'ล็อกบัญชีผู้ใช้ที่ถูกโจมตีชั่วคราว' },
        { en: 'Enable rate limiting / fail2ban on the exposed service', th: 'เปิด rate limiting / fail2ban บนบริการที่เปิดสู่ภายนอก' }
      ],
      eradication: [
        { en: 'Confirm no successful logins from the source IP in auth logs', th: 'ตรวจสอบ auth log ว่าไม่มีการล็อกอินสำเร็จจาก IP ต้นทาง' },
        { en: 'Force password rotation for all targeted accounts', th: 'บังคับเปลี่ยนรหัสผ่านของทุกบัญชีที่ถูกโจมตี' },
        { en: 'Disable password auth; enforce key-based login or MFA', th: 'ปิดการยืนยันตัวตนด้วยรหัสผ่าน และบังคับใช้ key-based หรือ MFA' }
      ],
      recovery: [
        { en: 'Unlock accounts after credential reset and user verification', th: 'ปลดล็อกบัญชีหลังเปลี่ยนรหัสผ่านและยืนยันตัวตนผู้ใช้' },
        { en: 'Monitor authentication logs closely for 72 hours', th: 'เฝ้าระวัง log การยืนยันตัวตนอย่างใกล้ชิด 72 ชั่วโมง' },
        { en: 'Add attacker IP to the threat-intel blocklist', th: 'เพิ่ม IP ผู้โจมตีลงใน blocklist ของ Threat Intel' }
      ]
    },
    credential_access: {
      name: 'Credential Theft / Dumping',
      containment: [
        { en: 'Isolate the host from the network via EDR', th: 'แยกเครื่องออกจากเครือข่ายผ่าน EDR' },
        { en: 'Disable accounts whose credentials may be exposed', th: 'ระงับบัญชีที่ข้อมูลรับรองอาจรั่วไหล' },
        { en: 'Block authentication attempts originating from the host', th: 'บล็อกความพยายามยืนยันตัวตนที่มาจากเครื่องนี้' }
      ],
      eradication: [
        { en: 'Capture memory image and collect forensic artefacts', th: 'เก็บ memory image และหลักฐานทางนิติวิทยาศาสตร์ดิจิทัล' },
        { en: 'Remove credential-dumping tools and persistence', th: 'ลบเครื่องมือขโมยรหัสผ่านและกลไกฝังตัว (persistence)' },
        { en: 'Reset all credentials cached on the host (consider krbtgt double reset)', th: 'รีเซ็ตรหัสผ่านทั้งหมดที่ถูกแคชบนเครื่อง (พิจารณารีเซ็ต krbtgt สองครั้ง)' }
      ],
      recovery: [
        { en: 'Reimage the host from a trusted gold image', th: 'ติดตั้งระบบใหม่จาก gold image ที่เชื่อถือได้' },
        { en: 'Enable LSA Protection / Credential Guard', th: 'เปิดใช้ LSA Protection / Credential Guard' },
        { en: 'Hunt for reuse of the stolen credentials across the estate', th: 'ล่าภัยคุกคาม (threat hunt) การนำรหัสผ่านที่ถูกขโมยไปใช้ซ้ำทั่วองค์กร' }
      ]
    },
    web_attack: {
      name: 'Web Application Attack',
      containment: [
        { en: 'Block attacker IP and deploy a WAF virtual patch', th: 'บล็อก IP ผู้โจมตีและติดตั้ง virtual patch บน WAF' },
        { en: 'Put the affected endpoint into maintenance if exploitation succeeded', th: 'ปิดปรับปรุง endpoint ที่ได้รับผลกระทบหากการโจมตีสำเร็จ' },
        { en: 'Preserve web server, WAF and application logs', th: 'เก็บรักษา log ของเว็บเซิร์ฟเวอร์ WAF และแอปพลิเคชัน' }
      ],
      eradication: [
        { en: 'Identify and patch the vulnerable code or component', th: 'ระบุและแก้ไขโค้ดหรือคอมโพเนนต์ที่มีช่องโหว่' },
        { en: 'Remove web shells / unauthorized files (compare FIM baseline)', th: 'ลบ web shell / ไฟล์ที่ไม่ได้รับอนุญาต (เทียบกับ baseline ของ FIM)' },
        { en: 'Rotate database and application secrets', th: 'เปลี่ยน secret ของฐานข้อมูลและแอปพลิเคชัน' }
      ],
      recovery: [
        { en: 'Redeploy from a trusted CI/CD artefact', th: 'Deploy ใหม่จาก artefact ที่เชื่อถือได้ใน CI/CD' },
        { en: 'Run a DAST / vulnerability scan before going live', th: 'สแกนช่องโหว่ (DAST) ก่อนเปิดให้บริการ' },
        { en: 'Monitor WAF and application logs for re-attempts', th: 'เฝ้าระวัง log ของ WAF และแอปฯ เพื่อตรวจจับการโจมตีซ้ำ' }
      ]
    },
    malware: {
      name: 'Malware / Malicious Execution',
      containment: [
        { en: 'Isolate the endpoint via EDR network containment', th: 'แยกเครื่องปลายทางออกจากเครือข่ายผ่าน EDR' },
        { en: 'Terminate the malicious process tree', th: 'หยุดการทำงานของ process tree ที่เป็นอันตราย' },
        { en: 'Block file hashes, domains and IPs in EDR / proxy', th: 'บล็อก hash ไฟล์ โดเมน และ IP ใน EDR / proxy' }
      ],
      eradication: [
        { en: 'Remove persistence (scheduled tasks, Run keys, services)', th: 'ลบกลไกฝังตัว (scheduled task, Run key, service)' },
        { en: 'Run a full AV/EDR scan and verify clean state', th: 'สแกน AV/EDR แบบเต็มและยืนยันว่าเครื่องสะอาด' },
        { en: 'Restore security tooling configuration (Defender, Sysmon)', th: 'คืนค่าการตั้งค่าเครื่องมือความปลอดภัย (Defender, Sysmon)' }
      ],
      recovery: [
        { en: 'Reimage the endpoint if integrity cannot be assured', th: 'ติดตั้งระบบใหม่หากไม่สามารถยืนยันความสมบูรณ์ของเครื่องได้' },
        { en: 'Restore user data from a clean backup', th: 'กู้คืนข้อมูลผู้ใช้จากข้อมูลสำรองที่ปลอดภัย' },
        { en: 'Enable PowerShell script-block logging and ASR rules', th: 'เปิด PowerShell script-block logging และกฎ ASR' }
      ]
    },
    recon: {
      name: 'Reconnaissance / Discovery',
      containment: [
        { en: 'Rate-limit or block the scanning source', th: 'จำกัดอัตราหรือบล็อกแหล่งที่ทำการสแกน' },
        { en: 'If internal source: treat the host as potentially compromised', th: 'หากมาจากภายใน: ถือว่าเครื่องนั้นอาจถูกยึดครองแล้ว' }
      ],
      eradication: [
        { en: 'Close unnecessary exposed ports and services', th: 'ปิดพอร์ตและบริการที่ไม่จำเป็นซึ่งเปิดเผยอยู่' },
        { en: 'Patch services identified by the scan', th: 'อัปเดตแพตช์บริการที่ถูกสแกนพบ' }
      ],
      recovery: [
        { en: 'Tune detection thresholds to reduce noise', th: 'ปรับค่า threshold ของการตรวจจับเพื่อลด false positive' },
        { en: 'Add the source to a watchlist for 30 days', th: 'เพิ่มแหล่งที่มาลงใน watchlist เป็นเวลา 30 วัน' }
      ]
    },
    ransomware: {
      name: 'Ransomware',
      containment: [
        { en: 'Disconnect affected hosts and file shares immediately', th: 'ตัดการเชื่อมต่อเครื่องและ file share ที่ได้รับผลกระทบทันที' },
        { en: 'Disable compromised accounts and block SMB lateral traffic', th: 'ระงับบัญชีที่ถูกยึดครองและบล็อกทราฟฟิก SMB ภายใน' },
        { en: 'Activate the IR team, management and legal (escalation)', th: 'ยกระดับแจ้งทีม IR ผู้บริหาร และฝ่ายกฎหมาย' }
      ],
      eradication: [
        { en: 'Identify the ransomware strain and initial access vector', th: 'ระบุสายพันธุ์ ransomware และช่องทางการเข้าถึงเริ่มต้น' },
        { en: 'Remove binaries and persistence across the environment', th: 'ลบไฟล์มัลแวร์และกลไกฝังตัวทั่วทั้งระบบ' },
        { en: 'Reset all privileged / domain admin credentials', th: 'รีเซ็ตรหัสผ่านบัญชีสิทธิ์สูง / Domain Admin ทั้งหมด' }
      ],
      recovery: [
        { en: 'Restore from offline / immutable backups after validation', th: 'กู้คืนจากข้อมูลสำรองแบบ offline / immutable หลังตรวจสอบแล้ว' },
        { en: 'Rebuild affected systems from hardened baselines', th: 'สร้างระบบที่ได้รับผลกระทบใหม่จาก baseline ที่ทำ hardening แล้ว' },
        { en: 'Assess PDPA / regulatory notification obligations', th: 'ประเมินหน้าที่การแจ้งเหตุตาม PDPA / หน่วยงานกำกับดูแล' }
      ]
    },
    phishing: {
      name: 'Phishing',
      containment: [
        { en: 'Purge the message from all mailboxes', th: 'ลบอีเมลดังกล่าวออกจากทุกกล่องจดหมาย' },
        { en: 'Block sender domain, URLs and attachment hashes', th: 'บล็อกโดเมนผู้ส่ง URL และ hash ของไฟล์แนบ' },
        { en: 'Reset credentials for users who clicked or opened', th: 'รีเซ็ตรหัสผ่านของผู้ใช้ที่คลิกหรือเปิดไฟล์' }
      ],
      eradication: [
        { en: 'Scan recipient endpoints for payload execution', th: 'สแกนเครื่องของผู้รับเพื่อหาการทำงานของ payload' },
        { en: 'Remove malicious inbox rules and OAuth grants', th: 'ลบ inbox rule และสิทธิ์ OAuth ที่เป็นอันตราย' }
      ],
      recovery: [
        { en: 'Notify affected users and run targeted awareness', th: 'แจ้งผู้ใช้ที่ได้รับผลกระทบและจัดอบรมสร้างความตระหนัก' },
        { en: 'Harden mail gateway rules (block .iso/.docm from external)', th: 'ปรับกฎ mail gateway (บล็อก .iso/.docm จากภายนอก)' }
      ]
    },
    c2: {
      name: 'Command & Control',
      containment: [
        { en: 'Block C2 IP/domain at firewall, proxy and DNS sinkhole', th: 'บล็อก IP/โดเมน C2 ที่ไฟร์วอลล์ proxy และ DNS sinkhole' },
        { en: 'Isolate the beaconing host', th: 'แยกเครื่องที่ส่ง beacon ออกจากเครือข่าย' }
      ],
      eradication: [
        { en: 'Identify the implant and its persistence mechanism', th: 'ระบุ implant และกลไกการฝังตัว' },
        { en: 'Remove the implant and reset credentials used on the host', th: 'ลบ implant และรีเซ็ตรหัสผ่านที่ใช้บนเครื่อง' },
        { en: 'Hunt for the same IOCs across the fleet', th: 'ล่าภัยคุกคามด้วย IOC เดียวกันทั่วทั้งองค์กร' }
      ],
      recovery: [
        { en: 'Reimage the host and return to service', th: 'ติดตั้งระบบใหม่และนำกลับมาใช้งาน' },
        { en: 'Monitor egress traffic for 30 days', th: 'เฝ้าระวังทราฟฟิกขาออกเป็นเวลา 30 วัน' },
        { en: 'Share IOCs with ThaiCERT / ISAC partners', th: 'แบ่งปัน IOC กับ ThaiCERT / เครือข่าย ISAC' }
      ]
    },
    lateral_movement: {
      name: 'Lateral Movement',
      containment: [
        { en: 'Isolate both the source and destination hosts', th: 'แยกทั้งเครื่องต้นทางและปลายทางออกจากเครือข่าย' },
        { en: 'Disable the account used for remote execution', th: 'ระงับบัญชีที่ใช้ในการสั่งงานระยะไกล' },
        { en: 'Restrict admin shares, SMB and WinRM between segments', th: 'จำกัด admin share, SMB และ WinRM ระหว่าง segment' }
      ],
      eradication: [
        { en: 'Remove PsExec service artefacts and dropped binaries', th: 'ลบ service ของ PsExec และไฟล์ที่ถูกวางไว้' },
        { en: 'Reset privileged credentials', th: 'รีเซ็ตรหัสผ่านบัญชีสิทธิ์สูง' },
        { en: 'Review DC logs (4624 type 3, 7045) for further spread', th: 'ตรวจสอบ log ของ DC (4624 type 3, 7045) เพื่อหาการแพร่กระจายเพิ่มเติม' }
      ],
      recovery: [
        { en: 'Implement tiered admin model and LAPS', th: 'ใช้โมเดล tiered admin และ LAPS' },
        { en: 'Restore affected hosts and validate integrity', th: 'กู้คืนเครื่องที่ได้รับผลกระทบและตรวจสอบความสมบูรณ์' }
      ]
    },
    privilege_escalation: {
      name: 'Privilege Escalation / Persistence',
      containment: [
        { en: 'Isolate the host or cordon the node/container', th: 'แยกเครื่องหรือ cordon node/container' },
        { en: 'Revoke elevated privileges and disable rogue accounts', th: 'เพิกถอนสิทธิ์ที่ถูกยกระดับและระงับบัญชีแปลกปลอม' },
        { en: 'Preserve evidence (logs, disk snapshot)', th: 'เก็บรักษาหลักฐาน (log, disk snapshot)' }
      ],
      eradication: [
        { en: 'Patch the exploited vulnerability (kernel, sudo, runtime)', th: 'แพตช์ช่องโหว่ที่ถูกใช้โจมตี (kernel, sudo, runtime)' },
        { en: 'Remove unauthorized accounts, tasks and persistence', th: 'ลบบัญชี task และกลไกฝังตัวที่ไม่ได้รับอนุญาต' },
        { en: 'Review sudoers / local admin group membership', th: 'ทบทวนสมาชิก sudoers / กลุ่ม local admin' }
      ],
      recovery: [
        { en: 'Rebuild from a hardened baseline', th: 'สร้างระบบใหม่จาก baseline ที่ทำ hardening แล้ว' },
        { en: 'Enforce least privilege / Pod Security Admission', th: 'บังคับใช้หลัก least privilege / Pod Security Admission' },
        { en: 'Verify with a CIS benchmark scan', th: 'ตรวจสอบด้วยการสแกนตาม CIS Benchmark' }
      ]
    },
    exfiltration: {
      name: 'Data Exfiltration',
      containment: [
        { en: 'Block the destination at proxy / firewall', th: 'บล็อกปลายทางที่ proxy / ไฟร์วอลล์' },
        { en: 'Suspend the user account and revoke session tokens', th: 'ระงับบัญชีผู้ใช้และเพิกถอน session token' },
        { en: 'Isolate the source host', th: 'แยกเครื่องต้นทางออกจากเครือข่าย' }
      ],
      eradication: [
        { en: 'Determine the scope and classification of data exfiltrated', th: 'ระบุขอบเขตและระดับชั้นความลับของข้อมูลที่รั่วไหล' },
        { en: 'Remove unsanctioned sync clients / exfil tools', th: 'ลบโปรแกรม sync / เครื่องมือส่งข้อมูลที่ไม่ได้รับอนุญาต' }
      ],
      recovery: [
        { en: 'Assess PDPA / GDPR breach notification (72h)', th: 'ประเมินการแจ้งเหตุละเมิดข้อมูลตาม PDPA / GDPR (ภายใน 72 ชม.)' },
        { en: 'Enforce DLP and CASB policies', th: 'บังคับใช้นโยบาย DLP และ CASB' }
      ]
    },
    cloud_account: {
      name: 'Cloud Account Compromise',
      containment: [
        { en: 'Revoke all active sessions and access keys', th: 'เพิกถอน session และ access key ที่ใช้งานอยู่ทั้งหมด' },
        { en: 'Enforce hardware MFA on the root account', th: 'บังคับใช้ hardware MFA กับบัญชี root' },
        { en: 'Apply restrictive SCPs to limit blast radius', th: 'ใช้ SCP แบบเข้มงวดเพื่อจำกัดผลกระทบ' }
      ],
      eradication: [
        { en: 'Review CloudTrail for all actions by the identity', th: 'ตรวจสอบ CloudTrail สำหรับทุกการกระทำของ identity นี้' },
        { en: 'Delete unauthorized IAM users, keys and resources', th: 'ลบ IAM user, key และทรัพยากรที่ไม่ได้รับอนุญาต' }
      ],
      recovery: [
        { en: 'Rotate all credentials and secrets in the account', th: 'เปลี่ยน credential และ secret ทั้งหมดในบัญชี' },
        { en: 'Enable GuardDuty and alerting on root usage', th: 'เปิดใช้ GuardDuty และการแจ้งเตือนเมื่อมีการใช้บัญชี root' }
      ]
    },
    default: {
      name: 'Generic Incident',
      containment: [
        { en: 'Scope the incident and isolate affected assets', th: 'กำหนดขอบเขตเหตุการณ์และแยกทรัพย์สินที่ได้รับผลกระทบ' },
        { en: 'Preserve volatile evidence', th: 'เก็บรักษาหลักฐานที่อาจสูญหาย' }
      ],
      eradication: [
        { en: 'Identify root cause and remove the threat', th: 'ระบุสาเหตุที่แท้จริงและกำจัดภัยคุกคาม' }
      ],
      recovery: [
        { en: 'Restore services and monitor', th: 'กู้คืนบริการและเฝ้าระวัง' },
        { en: 'Document lessons learned', th: 'บันทึกบทเรียนที่ได้รับ (lessons learned)' }
      ]
    }
  };

  const PHASES = ['containment', 'eradication', 'recovery'];

  /* ================================================================
   * State
   * ================================================================ */
  const state = {
    incidents: [],
    filtered: [],
    filters: { q: '', severity: 'all', status: 'all' },
    sort: { key: 'timestamp', dir: 'desc' },
    persisted: loadPersisted(),
    activeId: null,
    lastFocus: null,
    dataSource: null,
    charts: { severity: null, volume: null }
  };

  /* ================================================================
   * Utilities
   * ================================================================ */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function debounce(fn, wait) {
    let timer = null;
    return function (...args) {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), wait);
    };
  }

  function fmt(template, params) {
    return String(template).replace(/\{(\w+)\}/g, (m, k) => (params && k in params ? params[k] : m));
  }

  function t(key, params) {
    const lang = state.persisted.lang;
    const str = (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
    return params ? fmt(str, params) : str;
  }

  function locale() {
    return state.persisted.lang === 'th' ? 'th-TH' : 'en-GB';
  }

  function formatDateTime(ts) {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleString(locale(), {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    });
  }

  function formatTimeShort(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function formatDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return '—';
    const totalMin = Math.round(ms / 60000);
    const d = Math.floor(totalMin / 1440);
    const h = Math.floor((totalMin % 1440) / 60);
    const m = totalMin % 60;
    const sep = state.persisted.lang === 'th' ? ' ' : '';
    const parts = [];
    if (d) parts.push(d + sep + t('unitD'));
    if (h || d) parts.push(h + sep + t('unitH'));
    parts.push(m + sep + t('unitM'));
    return parts.join(' ');
  }

  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  /* ================================================================
   * Persistence (localStorage)
   * ================================================================ */
  function defaultPersisted(lang) {
    return { version: 1, lang: lang || 'th', statuses: {}, resolvedAt: {}, playbook: {}, notes: {}, notesUpdated: {}, simulated: [] };
  }

  function loadPersisted() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultPersisted();
      const parsed = JSON.parse(raw);
      const base = defaultPersisted(parsed && I18N[parsed.lang] ? parsed.lang : 'th');
      ['statuses', 'resolvedAt', 'playbook', 'notes', 'notesUpdated'].forEach((k) => {
        if (parsed && isPlainObject(parsed[k])) base[k] = parsed[k];
      });
      if (parsed && Array.isArray(parsed.simulated)) {
        base.simulated = parsed.simulated.filter((i) => i && i.id && i.timestamp);
      }
      // Drop invalid status values that may have been tampered with.
      Object.keys(base.statuses).forEach((id) => {
        if (!STATUSES.includes(base.statuses[id])) delete base.statuses[id];
      });
      return base;
    } catch (err) {
      console.warn('[SOC] Could not read persisted state, starting fresh.', err);
      return defaultPersisted();
    }
  }

  function savePersisted() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state.persisted));
    } catch (err) {
      console.warn('[SOC] Could not persist state (storage full or disabled).', err);
    }
  }

  /* ================================================================
   * Data loading
   * ================================================================ */
  function readEmbeddedData() {
    const node = document.getElementById('embedded-incidents');
    if (!node) throw new Error('Embedded dataset not found');
    return JSON.parse(node.textContent);
  }

  async function loadIncidents() {
    const isFileProtocol = window.location.protocol === 'file:';
    if (!isFileProtocol) {
      try {
        const res = await fetch(DATA_URL, { cache: 'no-store', headers: { Accept: 'application/json' } });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        if (!Array.isArray(data)) throw new Error('Unexpected data format');
        state.dataSource = 'live';
        return data;
      } catch (err) {
        console.warn('[SOC] fetch() failed, falling back to embedded dataset.', err);
      }
    }
    state.dataSource = 'embedded';
    return readEmbeddedData();
  }

  /**
   * Shift all timestamps so the newest alert lands a few minutes before "now".
   * Keeps the demo's "last 24 hours" views meaningful no matter when it's opened.
   */
  function rebaseTimestamps(list) {
    const times = list.map((i) => Date.parse(i.timestamp)).filter(Number.isFinite);
    if (!times.length) return list;
    const newest = Math.max.apply(null, times);
    const shift = (Date.now() - 7 * 60 * 1000) - newest;
    const move = (iso) => {
      const v = Date.parse(iso);
      return Number.isFinite(v) ? new Date(v + shift).toISOString() : iso;
    };
    return list.map((inc) => {
      const copy = JSON.parse(JSON.stringify(inc));
      copy.timestamp = move(inc.timestamp);
      if (copy.resolved_at) copy.resolved_at = move(inc.resolved_at);
      if (copy.raw_log && copy.raw_log.timestamp) copy.raw_log.timestamp = move(inc.raw_log.timestamp);
      return copy;
    });
  }

  function normalizeSingleIncident(i) {
    return {
      ...i,
      severity: SEVERITIES.includes(i.severity) ? i.severity : 'Low',
      status: STATUSES.includes(i.status) ? i.status : 'Open',
      mitre: i.mitre || { tactic: '—', id: '—', name: '—' },
      asset: i.asset || { hostname: '—', ip: '—', os: '—' },
      _ts: Date.parse(i.timestamp)
    };
  }

  function normalizeIncidents(list) {
    return rebaseTimestamps(list)
      .filter((i) => i && i.id && i.timestamp)
      .map(normalizeSingleIncident);
  }

  const SIMULATED_TEMPLATES = [
    {
      title: 'Suspicious WMI remote process execution across subnet',
      severity: 'High',
      category: 'lateral_movement',
      mitre: { tactic: 'Execution', id: 'T1047', name: 'Windows Management Instrumentation' },
      rule_id: '92150',
      src_ip: '10.20.5.33',
      dst_ip: '10.30.0.15',
      asset: { hostname: 'db-srv-01', ip: '10.30.0.15', os: 'Windows Server 2022' },
      raw_log: { rule: { level: 12, id: '92150', groups: ['windows', 'sysmon', 'wmi'] }, agent: { id: '015', name: 'db-srv-01' }, data: { commandLine: 'wmic /node:10.30.0.15 process call create "powershell -enc SQBFAFgA"' } }
    },
    {
      title: 'Tor exit node inbound connection to SSH bastion',
      severity: 'Medium',
      category: 'brute_force',
      mitre: { tactic: 'Initial Access', id: 'T1133', name: 'External Remote Services' },
      rule_id: '5710',
      src_ip: '198.51.100.142',
      dst_ip: '10.10.0.5',
      asset: { hostname: 'bastion-01', ip: '10.10.0.5', os: 'Ubuntu 22.04 LTS' },
      raw_log: { rule: { level: 8, id: '5710', groups: ['syslog', 'sshd', 'threat_intel'] }, agent: { id: '003', name: 'bastion-01' }, data: { srcip: '198.51.100.142', dstport: '22', tag: 'tor-exit' } }
    },
    {
      title: 'Volume Shadow Copy deletion attempt (vssadmin.exe)',
      severity: 'Critical',
      category: 'ransomware',
      mitre: { tactic: 'Impact', id: 'T1490', name: 'Inhibit System Recovery' },
      rule_id: '92920',
      src_ip: '10.20.4.7',
      dst_ip: '10.20.4.7',
      asset: { hostname: 'acct-ws-007', ip: '10.20.4.7', os: 'Windows 11 Enterprise' },
      raw_log: { rule: { level: 15, id: '92920', groups: ['windows', 'sysmon', 'ransomware'] }, agent: { id: '007', name: 'acct-ws-007' }, data: { commandLine: 'vssadmin.exe delete shadows /all /quiet', user: 'CORP\\a.kanya' } }
    },
    {
      title: 'AWS IAM AccessKey created for dormant service account',
      severity: 'High',
      category: 'cloud_account',
      mitre: { tactic: 'Persistence', id: 'T1098.001', name: 'Account Manipulation: Additional Cloud Credentials' },
      rule_id: '80260',
      src_ip: '203.0.113.175',
      dst_ip: 'iam.amazonaws.com',
      asset: { hostname: 'aws-prod (1234-5678-9012)', ip: 'ap-southeast-1', os: 'AWS Account' },
      raw_log: { rule: { level: 12, id: '80260', groups: ['amazon', 'aws_cloudtrail'] }, agent: { id: '000', name: 'wazuh-manager-01' }, data: { eventName: 'CreateAccessKey', userName: 'svc-legacy-ci', sourceIPAddress: '203.0.113.175' } }
    },
    {
      title: 'DNS exfiltration spike — Base64-encoded TXT queries',
      severity: 'High',
      category: 'exfiltration',
      mitre: { tactic: 'Exfiltration', id: 'T1048.003', name: 'Exfiltration Over Alternative Protocol' },
      rule_id: '100512',
      src_ip: '10.20.7.21',
      dst_ip: '192.0.2.88',
      asset: { hostname: 'eng-ws-021', ip: '10.20.7.21', os: 'macOS 15 Sequoia' },
      raw_log: { rule: { level: 11, id: '100512', groups: ['zeek', 'dns', 'dlp'] }, agent: { id: '006', name: 'zeek-sensor-01' }, data: { query: 'Y29uZmlkZW50aWFsLWRiLWR1bXA.exfil.example', qtype: 'TXT', queries_1m: 412 } }
    }
  ];

  function simulateIncomingAlert(templateIndex) {
    const maxNum = state.incidents.reduce((max, inc) => {
      const m = /^INC-(\d+)$/.exec(inc.id);
      return m ? Math.max(max, Number(m[1])) : max;
    }, 1024);
    const idx = Number.isInteger(templateIndex)
      ? Math.abs(templateIndex) % SIMULATED_TEMPLATES.length
      : state.persisted.simulated.length % SIMULATED_TEMPLATES.length;
    const tpl = SIMULATED_TEMPLATES[idx];
    const nowIso = new Date().toISOString();
    const nextId = 'INC-' + (maxNum + 1);
    const rawCopy = JSON.parse(JSON.stringify(tpl.raw_log));
    rawCopy.timestamp = nowIso;

    const record = {
      id: nextId,
      timestamp: nowIso,
      title: tpl.title,
      severity: tpl.severity,
      status: 'Open',
      category: tpl.category,
      mitre: { ...tpl.mitre },
      rule_id: tpl.rule_id,
      src_ip: tpl.src_ip,
      dst_ip: tpl.dst_ip,
      asset: { ...tpl.asset },
      raw_log: rawCopy
    };

    state.persisted.simulated.push(record);
    savePersisted();
    state.incidents.unshift(normalizeSingleIncident(record));
    renderKpis();
    applyFilters();
    toast(t('toastSimulated', { severity: record.severity, id: record.id }), record.severity === 'Critical' ? 'error' : 'warn');
  }

  /* ================================================================
   * Derived incident accessors (merge seed + persisted overrides)
   * ================================================================ */
  function getStatus(inc) {
    return state.persisted.statuses[inc.id] || inc.status;
  }

  function getResolvedAt(inc) {
    if (getStatus(inc) !== 'Resolved') return null;
    return state.persisted.resolvedAt[inc.id] || inc.resolved_at || null;
  }

  function getPlaybook(inc) {
    return PLAYBOOKS[inc.category] || PLAYBOOKS.default;
  }

  function playbookProgress(inc) {
    const pb = getPlaybook(inc);
    const checks = state.persisted.playbook[inc.id] || {};
    let total = 0;
    let done = 0;
    PHASES.forEach((phase) => {
      (pb[phase] || []).forEach((_, idx) => {
        total += 1;
        if (checks[phase + '-' + idx]) done += 1;
      });
    });
    return { done, total };
  }

  function findIncident(id) {
    return state.incidents.find((i) => i.id === id) || null;
  }

  function setStatus(id, status) {
    const inc = findIncident(id);
    if (!inc || !STATUSES.includes(status)) return;
    if (getStatus(inc) === status) return;

    if (status === inc.status) delete state.persisted.statuses[id];
    else state.persisted.statuses[id] = status;

    if (status === 'Resolved') {
      // Keep the seeded resolution time when restoring a seeded "Resolved" incident.
      if (inc.status === 'Resolved' && inc.resolved_at) delete state.persisted.resolvedAt[id];
      else state.persisted.resolvedAt[id] = new Date().toISOString();
    } else {
      delete state.persisted.resolvedAt[id];
    }

    savePersisted();
    applyFilters();
    renderKpis();
    if (state.activeId === id) renderDrawer();
    toast(t('toastStatus', { id, status }), status === 'Resolved' ? 'success' : 'info');
  }

  /* ================================================================
   * Filtering & sorting
   * ================================================================ */
  function matchesQuery(inc, q) {
    if (!q) return true;
    const haystack = [
      inc.id, inc.title, inc.src_ip, inc.dst_ip,
      inc.asset.hostname, inc.asset.ip,
      inc.mitre.id, inc.mitre.name, inc.mitre.tactic, inc.rule_id
    ].join(' ').toLowerCase();
    return q.split(/\s+/).filter(Boolean).every((term) => haystack.includes(term));
  }

  function sortIncidents(list) {
    const { key, dir } = state.sort;
    const mul = dir === 'asc' ? 1 : -1;
    const value = (inc) => {
      switch (key) {
        case 'severity': return SEVERITY_RANK[inc.severity];
        case 'status': return STATUS_RANK[getStatus(inc)];
        case 'timestamp': return inc._ts;
        case 'title': return inc.title.toLowerCase();
        default: return String(inc[key] || '').toLowerCase();
      }
    };
    return list.slice().sort((a, b) => {
      const va = value(a);
      const vb = value(b);
      if (va < vb) return -1 * mul;
      if (va > vb) return 1 * mul;
      return b._ts - a._ts;
    });
  }

  function applyFilters() {
    const q = state.filters.q.trim().toLowerCase();
    const { severity, status } = state.filters;
    state.filtered = sortIncidents(state.incidents.filter((inc) =>
      (severity === 'all' || inc.severity === severity) &&
      (status === 'all' || getStatus(inc) === status) &&
      matchesQuery(inc, q)
    ));
    renderTable();
    renderCharts();
  }

  /* ================================================================
   * Rendering: KPIs
   * ================================================================ */
  function renderKpis() {
    const now = Date.now();
    const last24 = state.incidents.filter((i) => now - i._ts <= DAY_MS);
    const assets = new Set(last24.map((i) => i.asset.hostname));

    const crit = state.incidents.filter((i) => i.severity === 'Critical');
    const high = state.incidents.filter((i) => i.severity === 'High');
    const critHighUnresolved = crit.concat(high).filter((i) => getStatus(i) !== 'Resolved').length;

    const count = (s) => state.incidents.filter((i) => getStatus(i) === s).length;
    const resolved = state.incidents.filter((i) => getStatus(i) === 'Resolved');
    const durations = resolved
      .map((i) => Date.parse(getResolvedAt(i)) - i._ts)
      .filter((d) => Number.isFinite(d) && d >= 0);
    const mttr = durations.length ? durations.reduce((a, b) => a + b, 0) / durations.length : NaN;

    $('#kpi-total').textContent = String(last24.length);
    $('#kpi-total-sub').textContent = t('kpiTotalSub', { n: assets.size });
    $('#kpi-crit').textContent = String(crit.length);
    $('#kpi-high').textContent = String(high.length);
    $('#kpi-crit-sub').textContent = t('kpiCritHighSub', { n: critHighUnresolved });
    $('#kpi-active').textContent = String(count('Investigating'));
    $('#kpi-active-sub').textContent = t('kpiActiveSub', { open: count('Open'), contained: count('Contained') });
    $('#kpi-mttr').textContent = durations.length ? formatDuration(mttr) : '—';
    $('#kpi-resolved').textContent = String(resolved.length);
    $('#kpi-mttr-sub').textContent = durations.length ? t('kpiMttrSub', { n: durations.length }) : t('kpiMttrNone');
    const navBadge = $('#nav-badge-open');
    if (navBadge) navBadge.textContent = String(count('Open') + count('Investigating'));
    if (window.SOCApp && window.SOCApp.notifyUpdate) window.SOCApp.notifyUpdate();
  }

  /* ================================================================
   * Rendering: Table
   * ================================================================ */
  function severityBadge(sev) {
    return '<span class="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset ' +
      SEVERITY_BADGE[sev] + '"><span class="h-1.5 w-1.5 rounded-full ' + SEVERITY_DOT[sev] + '"></span>' + escapeHtml(sev) + '</span>';
  }

  function statusSelectHtml(inc, extraClass) {
    const current = getStatus(inc);
    const opts = STATUSES.map((s) =>
      '<option value="' + s + '"' + (s === current ? ' selected' : '') + '>' + s + '</option>'
    ).join('');
    return '<select data-status-for="' + escapeHtml(inc.id) + '" aria-label="Status ' + escapeHtml(inc.id) + '" ' +
      'class="status-select soc-select rounded-lg border py-1 pl-2.5 text-xs font-semibold focus:outline-none focus:ring-2 focus:ring-emerald-500/30 ' +
      STATUS_STYLE[current] + ' ' + (extraClass || '') + '">' + opts + '</select>';
  }

  function renderTable() {
    const tbody = $('#incident-tbody');
    $('#result-count').textContent = t('showing', { n: state.filtered.length, total: state.incidents.length });

    if (!state.filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="px-4 py-14 text-center text-sm text-slate-500">' + escapeHtml(t('noResults')) + '</td></tr>';
      updateSortIndicators();
      return;
    }

    tbody.innerHTML = state.filtered.map((inc) => {
      const status = getStatus(inc);
      const muted = status === 'Resolved' ? ' opacity-60' : '';
      return '<tr data-id="' + escapeHtml(inc.id) + '" tabindex="0" ' +
        'class="incident-row cursor-pointer transition-colors hover:bg-slate-800/50 focus:bg-slate-800/60 focus:outline-none' +
        (state.activeId === inc.id ? ' bg-slate-800/60' : '') + '">' +
        '<td class="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-emerald-300">' + escapeHtml(inc.id) + '</td>' +
        '<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-400">' + escapeHtml(formatDateTime(inc.timestamp)) + '</td>' +
        '<td class="max-w-[22rem] px-4 py-3' + muted + '"><p class="truncate font-medium text-slate-100" title="' + escapeHtml(inc.title) + '">' + escapeHtml(inc.title) + '</p>' +
          '<p class="mt-0.5 text-[11px] text-slate-500">Rule ' + escapeHtml(inc.rule_id) + '</p></td>' +
        '<td class="px-4 py-3"><span class="inline-flex items-center rounded-md bg-violet-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-violet-300 ring-1 ring-inset ring-violet-500/30">' +
          escapeHtml(inc.mitre.id) + '</span><p class="mt-1 max-w-[14rem] truncate text-[11px] text-slate-400" title="' + escapeHtml(inc.mitre.name) + '">' + escapeHtml(inc.mitre.name) + '</p></td>' +
        '<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-300">' + escapeHtml(inc.src_ip) + '</td>' +
        '<td class="whitespace-nowrap px-4 py-3"><p class="text-sm text-slate-200">' + escapeHtml(inc.asset.hostname) + '</p>' +
          '<p class="font-mono text-[11px] text-slate-500">' + escapeHtml(inc.asset.ip) + '</p></td>' +
        '<td class="whitespace-nowrap px-4 py-3">' + severityBadge(inc.severity) + '</td>' +
        '<td class="whitespace-nowrap px-4 py-3">' + statusSelectHtml(inc) + '</td>' +
        '</tr>';
    }).join('');

    updateSortIndicators();
  }

  function updateSortIndicators() {
    $$('.sort-btn').forEach((btn) => {
      const ind = $('.sort-ind', btn);
      const active = btn.dataset.sort === state.sort.key;
      ind.textContent = active ? (state.sort.dir === 'asc' ? '▲' : '▼') : '';
      btn.classList.toggle('text-emerald-300', active);
      btn.closest('th').setAttribute('aria-sort', active ? (state.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none');
    });
  }

  /* ================================================================
   * Rendering: Charts
   * ================================================================ */
  function chartsAvailable() {
    return typeof window.Chart !== 'undefined';
  }

  function initCharts() {
    if (!chartsAvailable()) {
      console.warn('[SOC] Chart.js not available (offline?). Charts disabled.');
      return;
    }
    const Chart = window.Chart;
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.borderColor = '#1e293b';
    Chart.defaults.font.family = "'Inter', 'Noto Sans Thai', system-ui, sans-serif";

    state.charts.severity = new Chart($('#chart-severity'), {
      type: 'doughnut',
      data: {
        labels: SEVERITIES,
        datasets: [{
          data: [0, 0, 0, 0],
          backgroundColor: SEVERITIES.map((s) => SEVERITY_COLORS[s]),
          borderColor: '#0f172a',
          borderWidth: 3,
          hoverOffset: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        plugins: {
          legend: { position: 'bottom', labels: { usePointStyle: true, pointStyle: 'circle', padding: 14, boxWidth: 8 } },
          tooltip: {
            callbacks: {
              label: (ctx) => {
                const total = ctx.dataset.data.reduce((a, b) => a + b, 0) || 1;
                return ' ' + ctx.label + ': ' + ctx.parsed + ' (' + Math.round((ctx.parsed / total) * 100) + '%)';
              }
            }
          }
        }
      },
      plugins: [{
        id: 'centerText',
        afterDraw(chart) {
          const meta = chart.getDatasetMeta(0);
          if (!meta || !meta.data.length) return;
          const { x, y } = meta.data[0];
          const total = chart.data.datasets[0].data.reduce((a, b) => a + b, 0);
          const ctx = chart.ctx;
          ctx.save();
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillStyle = '#f8fafc';
          ctx.font = "700 26px 'Inter', sans-serif";
          ctx.fillText(String(total), x, y - 8);
          ctx.fillStyle = '#64748b';
          ctx.font = "500 11px 'Inter', 'Noto Sans Thai', sans-serif";
          ctx.fillText(t('chartAlerts'), x, y + 14);
          ctx.restore();
        }
      }]
    });

    state.charts.volume = new Chart($('#chart-volume'), {
      type: 'bar',
      data: { labels: [], datasets: [] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { stacked: true, grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 12, font: { family: "'JetBrains Mono', monospace", size: 10 } } },
          y: { stacked: true, beginAtZero: true, ticks: { precision: 0, stepSize: 1 }, grid: { color: '#1e293b' } }
        },
        plugins: {
          legend: { position: 'top', align: 'end', labels: { usePointStyle: true, pointStyle: 'rectRounded', boxWidth: 8, padding: 12 } },
          tooltip: {
            callbacks: {
              footer: (items) => t('chartAlerts') + ': ' + items.reduce((a, i) => a + i.parsed.y, 0)
            }
          }
        }
      }
    });
  }

  function renderCharts() {
    if (!state.charts.severity || !state.charts.volume) return;

    // Severity doughnut
    state.charts.severity.data.datasets[0].data = SEVERITIES.map(
      (s) => state.filtered.filter((i) => i.severity === s).length
    );
    state.charts.severity.update();

    // Hourly volume (last 24 hourly buckets, ending with the current hour)
    const end = new Date();
    end.setMinutes(0, 0, 0);
    const endMs = end.getTime() + HOUR_MS;
    const startMs = endMs - DAY_MS;
    const labels = [];
    for (let h = 0; h < 24; h += 1) labels.push(formatTimeShort(startMs + h * HOUR_MS));

    const buckets = {};
    SEVERITIES.forEach((s) => { buckets[s] = new Array(24).fill(0); });
    state.filtered.forEach((inc) => {
      if (inc._ts < startMs || inc._ts >= endMs) return;
      const idx = Math.floor((inc._ts - startMs) / HOUR_MS);
      buckets[inc.severity][idx] += 1;
    });

    state.charts.volume.data.labels = labels;
    state.charts.volume.data.datasets = SEVERITIES.map((s) => ({
      label: s,
      data: buckets[s],
      backgroundColor: SEVERITY_COLORS[s] + 'cc',
      hoverBackgroundColor: SEVERITY_COLORS[s],
      borderRadius: 3,
      borderSkipped: false,
      maxBarThickness: 22
    }));
    state.charts.volume.update();
  }

  /* ================================================================
   * Rendering: Investigation drawer
   * ================================================================ */
  function highlightJson(obj) {
    const json = JSON.stringify(obj, null, 2);
    const re = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    let out = '';
    let last = 0;
    json.replace(re, (match, str, colon, literal, offset) => {
      out += escapeHtml(json.slice(last, offset));
      if (str) {
        out += colon
          ? '<span class="text-sky-300">' + escapeHtml(str) + '</span>' + escapeHtml(colon)
          : '<span class="text-emerald-300">' + escapeHtml(str) + '</span>';
      } else if (literal) {
        out += '<span class="text-violet-300">' + escapeHtml(literal) + '</span>';
      } else {
        out += '<span class="text-amber-300">' + escapeHtml(match) + '</span>';
      }
      last = offset + match.length;
      return match;
    });
    out += escapeHtml(json.slice(last));
    return out;
  }

  function metaItem(label, valueHtml, full) {
    return '<div class="' + (full ? 'sm:col-span-2' : '') + '"><dt class="text-[11px] font-medium uppercase tracking-wider text-slate-500">' +
      escapeHtml(label) + '</dt><dd class="mt-0.5 break-words text-slate-200">' + valueHtml + '</dd></div>';
  }

  function mitreUrl(id) {
    if (!/^T\d{4}(\.\d{3})?$/.test(id)) return null;
    return 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';
  }

  function isPublicIpv4(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    return true;
  }

  function threatIntelHtml(ip) {
    if (!isPublicIpv4(ip)) return '';
    const enc = encodeURIComponent(ip);
    const link = (href, label) =>
      '<a href="' + href + '" target="_blank" rel="noopener noreferrer" class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-sky-300 ring-1 ring-slate-700 transition hover:bg-sky-500/15 hover:text-sky-200">' + label + ' ↗</a>';
    return '<div class="mt-1.5 flex flex-wrap items-center gap-1.5"><span class="text-[10px] text-slate-500">' + escapeHtml(t('threatIntel')) + ':</span>' +
      link('https://www.virustotal.com/gui/ip-address/' + enc, 'VirusTotal') +
      link('https://www.abuseipdb.com/check/' + enc, 'AbuseIPDB') +
      link('https://www.shodan.io/host/' + enc, 'Shodan') + '</div>';
  }

  function pivotButton(query) {
    if (!query || query === '—') return '';
    return ' <button type="button" data-pivot="' + escapeHtml(query) + '" class="ml-1.5 rounded bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 ring-1 ring-emerald-500/30 transition hover:bg-emerald-500/20">' +
      escapeHtml(t('pivotFilter')) + '</button>';
  }

  function renderDrawer() {
    const inc = findIncident(state.activeId);
    if (!inc) return;
    const status = getStatus(inc);
    const resolvedAt = getResolvedAt(inc);
    const raw = inc.raw_log || {};
    const rule = raw.rule || {};
    const agent = raw.agent || {};

    $('#drawer-title').textContent = inc.title;
    $('#drawer-badges').innerHTML =
      '<span class="font-mono text-xs font-semibold text-emerald-300">' + escapeHtml(inc.id) + '</span>' +
      severityBadge(inc.severity) +
      '<span class="inline-flex items-center rounded-md bg-violet-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-violet-300 ring-1 ring-inset ring-violet-500/30">' +
      escapeHtml(inc.mitre.id) + '</span>' +
      '<span class="text-xs text-slate-500">' + escapeHtml(getPlaybook(inc).name) + '</span>';

    // Status select in drawer
    const sel = $('#drawer-status');
    sel.innerHTML = STATUSES.map((s) => '<option value="' + s + '"' + (s === status ? ' selected' : '') + '>' + s + '</option>').join('');
    sel.className = 'soc-select rounded-lg border py-1.5 pl-2.5 text-xs font-semibold focus:outline-none focus:ring-2 focus:ring-emerald-500/30 ' + STATUS_STYLE[status];

    // Meta grid
    const url = mitreUrl(inc.mitre.id);
    const mono = (v) => '<span class="font-mono text-[13px]">' + escapeHtml(v) + '</span>';
    const openFor = (resolvedAt ? Date.parse(resolvedAt) : Date.now()) - inc._ts;
    $('#drawer-meta').innerHTML = [
      metaItem(t('fDetected'), mono(formatDateTime(inc.timestamp))),
      metaItem(resolvedAt ? t('fResolved') : t('fTimeOpen'),
        resolvedAt ? mono(formatDateTime(resolvedAt)) + ' <span class="text-xs text-slate-500">(' + escapeHtml(formatDuration(openFor)) + ')</span>'
          : mono(formatDuration(openFor))),
      metaItem(t('fSrc'), mono(inc.src_ip) + pivotButton(inc.src_ip) + threatIntelHtml(inc.src_ip)),
      metaItem(t('fDst'), mono(inc.dst_ip)),
      metaItem(t('fAsset'), escapeHtml(inc.asset.hostname) + pivotButton(inc.asset.hostname) + ' <span class="font-mono text-xs text-slate-500">' + escapeHtml(inc.asset.ip) + '</span><br><span class="text-xs text-slate-500">' + escapeHtml(inc.asset.os) + '</span>'),
      metaItem(t('fAgent'), escapeHtml((agent.name || '—') + (agent.id ? ' (#' + agent.id + ')' : ''))),
      metaItem(t('fRule'), mono(inc.rule_id) + ' <span class="text-xs text-slate-500">· ' + escapeHtml(t('fLevel')) + ' ' + escapeHtml(rule.level != null ? rule.level : '—') + '</span>'),
      metaItem(t('fTactic'), escapeHtml(inc.mitre.tactic)),
      metaItem(t('fTechnique'), mono(inc.mitre.id) + ' ' + escapeHtml(inc.mitre.name) +
        (url ? '<br><a href="' + escapeHtml(url) + '" target="_blank" rel="noopener noreferrer" class="text-xs text-sky-400 hover:text-sky-300 hover:underline">' + escapeHtml(t('viewMitre')) + '</a>' : ''), true),
      metaItem(t('fGroups'), (rule.groups || []).map((g) =>
        '<span class="mr-1 mt-1 inline-block rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">' + escapeHtml(g) + '</span>').join('') || '—', true)
    ].join('');

    renderCaseBrief(inc);
    renderPlaybook(inc);

    // Notes
    const notes = $('#drawer-notes');
    if (document.activeElement !== notes) notes.value = state.persisted.notes[inc.id] || '';
    const updated = state.persisted.notesUpdated[inc.id];
    $('#notes-status').textContent = updated ? t('notesSaved', { time: formatDateTime(updated) }) : '';

    // Raw log
    $('#drawer-raw').innerHTML = highlightJson(raw);
    $('#btn-copy-raw-label').textContent = t('copy');
  }

  function renderCaseBrief(inc) {
    const section = $('#case-brief-section');
    const brief = inc.case_brief;
    if (!brief) {
      section.classList.add('hidden');
      return;
    }
    section.classList.remove('hidden');
    $('#case-brief-source').textContent = brief.source || '—';
    $('#case-brief-details').innerHTML = [
      metaItem(t('casePath'), '<span class="font-mono text-[12px] break-all">' + escapeHtml(brief.affected_path || '—') + '</span>'),
      metaItem(t('caseChange'), escapeHtml(brief.change || '—')),
      metaItem(t('caseAlertDetails'), escapeHtml(brief.alert_details || brief.source || '?'), true)
    ].join('');
    $('#case-brief-evidence').innerHTML = (brief.evidence || []).map((item) => '<li>' + escapeHtml(item) + '</li>').join('');
    $('#case-brief-assessment').innerHTML = '<span class="font-semibold">' + escapeHtml(t('caseAssessment')) + ':</span> ' + escapeHtml(brief.assessment || '—');
    const response = [
      ['caseContainment', brief.containment],
      ['caseRecovery', brief.recovery],
      ['caseVerification', brief.verification]
    ];
    $('#case-brief-response').innerHTML = response.map(([label, value]) =>
      '<div class="rounded-lg border border-slate-700 bg-slate-950/60 p-3"><p class="text-xs font-semibold text-emerald-300">' +
      escapeHtml(t(label)) + '</p><p class="mt-1 text-slate-300">' + escapeHtml(value || '—') + '</p></div>'
    ).join('');
  }

  function renderPlaybook(inc) {
    const pb = getPlaybook(inc);
    const checks = state.persisted.playbook[inc.id] || {};
    const lang = state.persisted.lang;
    const phaseColor = { containment: 'text-red-300', eradication: 'text-amber-300', recovery: 'text-emerald-300' };

    $('#playbook-phases').innerHTML = PHASES.map((phase, pIdx) => {
      const steps = pb[phase] || [];
      const items = steps.map((step, idx) => {
        const key = phase + '-' + idx;
        const id = 'pb-' + key;
        const checked = !!checks[key];
        return '<li><label for="' + id + '" class="group flex cursor-pointer items-start gap-2.5 rounded-lg p-1.5 transition hover:bg-slate-800/60">' +
          '<input id="' + id + '" type="checkbox" data-pb-key="' + key + '"' + (checked ? ' checked' : '') +
          ' class="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-slate-600 bg-slate-950 accent-emerald-500" />' +
          '<span class="text-[13px] leading-snug ' + (checked ? 'text-slate-500 line-through' : 'text-slate-300') + '">' +
          escapeHtml(step[lang] || step.en) + '</span></label></li>';
      }).join('');
      return '<div class="rounded-lg border border-slate-800 bg-slate-950/60 p-3">' +
        '<p class="mb-2 text-xs font-semibold uppercase tracking-wider ' + phaseColor[phase] + '">' +
        (pIdx + 1) + '. ' + escapeHtml(t('phase_' + phase)) + '</p><ul class="space-y-1">' + items + '</ul></div>';
    }).join('');

    const { done, total } = playbookProgress(inc);
    $('#playbook-progress-text').textContent = t('playbookProgress', { done, total });
    $('#playbook-progress-bar').style.width = (total ? Math.round((done / total) * 100) : 0) + '%';
  }

  function openDrawer(id) {
    if (!findIncident(id)) return;
    state.lastFocus = document.activeElement;
    state.activeId = id;
    renderDrawer();
    $('#drawer-body').scrollTop = 0;

    const drawer = $('#drawer');
    drawer.classList.remove('pointer-events-none');
    drawer.setAttribute('aria-hidden', 'false');
    $('#drawer-overlay').classList.replace('opacity-0', 'opacity-100');
    $('#drawer-panel').classList.replace('translate-x-full', 'translate-x-0');
    document.body.style.overflow = 'hidden';
    setTimeout(() => $('#drawer-panel').focus(), 50);
    highlightActiveRow();
  }

  function closeDrawer() {
    if (!state.activeId) return;
    flushNotes();
    state.activeId = null;
    const drawer = $('#drawer');
    drawer.classList.add('pointer-events-none');
    drawer.setAttribute('aria-hidden', 'true');
    $('#drawer-overlay').classList.replace('opacity-100', 'opacity-0');
    $('#drawer-panel').classList.replace('translate-x-0', 'translate-x-full');
    document.body.style.overflow = '';
    highlightActiveRow();
    if (state.lastFocus && typeof state.lastFocus.focus === 'function' && document.contains(state.lastFocus)) {
      state.lastFocus.focus();
    }
  }

  function highlightActiveRow() {
    $$('.incident-row').forEach((row) => row.classList.toggle('bg-slate-800/60', row.dataset.id === state.activeId));
  }

  /* ---------- Notes autosave ---------- */
  let pendingNotes = null;

  function saveNotesNow() {
    if (!pendingNotes) return;
    const { id, value } = pendingNotes;
    pendingNotes = null;
    if (value.trim()) {
      state.persisted.notes[id] = value;
      state.persisted.notesUpdated[id] = new Date().toISOString();
    } else {
      delete state.persisted.notes[id];
      delete state.persisted.notesUpdated[id];
    }
    savePersisted();
    if (state.activeId === id) {
      const updated = state.persisted.notesUpdated[id];
      $('#notes-status').textContent = updated ? t('notesSaved', { time: formatDateTime(updated) }) : '';
    }
  }

  const debouncedSaveNotes = debounce(saveNotesNow, 500);

  function flushNotes() {
    saveNotesNow();
  }

  /* ================================================================
   * Export
   * ================================================================ */
  function exportRecord(inc) {
    const pb = playbookProgress(inc);
    return {
      id: inc.id,
      timestamp: inc.timestamp,
      title: inc.title,
      severity: inc.severity,
      status: getStatus(inc),
      resolved_at: getResolvedAt(inc),
      category: inc.category,
      mitre_tactic: inc.mitre.tactic,
      mitre_id: inc.mitre.id,
      mitre_technique: inc.mitre.name,
      rule_id: inc.rule_id,
      src_ip: inc.src_ip,
      dst_ip: inc.dst_ip,
      asset_hostname: inc.asset.hostname,
      asset_ip: inc.asset.ip,
      asset_os: inc.asset.os,
      playbook: getPlaybook(inc).name,
      playbook_progress: pb.done + '/' + pb.total,
      analyst_notes: state.persisted.notes[inc.id] || ''
    };
  }

  function csvCell(value) {
    let s = value == null ? '' : String(value);
    // Neutralise CSV / formula injection (OWASP recommendation).
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function timestampForFile() {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes());
  }

  function downloadFile(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportData(format) {
    flushNotes();
    if (!state.filtered.length) {
      toast(t('toastNothing'), 'warn');
      return;
    }
    const records = state.filtered.map(exportRecord);
    const stamp = timestampForFile();

    if (format === 'json') {
      const payload = {
        report: {
          title: 'SOC Incident Triage Report',
          generated_at: new Date().toISOString(),
          generator: 'SOC Triage Dashboard (static)',
          data_source: state.dataSource,
          filters: { ...state.filters },
          sort: { ...state.sort },
          total_incidents: records.length,
          severity_summary: SEVERITIES.reduce((acc, s) => { acc[s] = records.filter((r) => r.severity === s).length; return acc; }, {}),
          status_summary: STATUSES.reduce((acc, s) => { acc[s] = records.filter((r) => r.status === s).length; return acc; }, {})
        },
        incidents: state.filtered.map((inc, idx) => ({ ...records[idx], raw_log: inc.raw_log, playbook_checklist: state.persisted.playbook[inc.id] || {} }))
      };
      downloadFile(JSON.stringify(payload, null, 2), 'soc-incidents-' + stamp + '.json', 'application/json;charset=utf-8');
    } else {
      const headers = Object.keys(records[0]);
      const lines = [headers.map(csvCell).join(',')].concat(
        records.map((r) => headers.map((h) => csvCell(r[h])).join(','))
      );
      // UTF-8 BOM so Excel renders Thai analyst notes correctly.
      downloadFile('\uFEFF' + lines.join('\r\n'), 'soc-incidents-' + stamp + '.csv', 'text/csv;charset=utf-8');
    }
    toast(t('toastExported', { n: records.length, fmt: format.toUpperCase() }), 'success');
  }

  /* ================================================================
   * Toasts
   * ================================================================ */
  function toast(message, type) {
    const colors = {
      success: 'border-emerald-500/40 text-emerald-200',
      info: 'border-sky-500/40 text-sky-200',
      warn: 'border-amber-500/40 text-amber-200',
      error: 'border-red-500/40 text-red-200'
    };
    const el = document.createElement('div');
    el.setAttribute('role', 'status');
    el.className = 'pointer-events-auto translate-y-2 rounded-xl border bg-slate-900/95 px-4 py-3 text-sm opacity-0 shadow-xl shadow-black/40 backdrop-blur transition-all duration-300 ' +
      (colors[type] || colors.info);
    el.textContent = message;
    $('#toast-container').appendChild(el);
    requestAnimationFrame(() => el.classList.remove('translate-y-2', 'opacity-0'));
    setTimeout(() => {
      el.classList.add('opacity-0', 'translate-y-2');
      setTimeout(() => el.remove(), 300);
    }, 3200);
  }

  /* ================================================================
   * Language
   * ================================================================ */
  function applyLanguage() {
    const lang = state.persisted.lang;
    document.documentElement.lang = lang;
    $$('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
    $$('[data-i18n-placeholder]').forEach((el) => { el.setAttribute('placeholder', t(el.dataset.i18nPlaceholder)); });
    $$('[data-i18n-title]').forEach((el) => {
      el.setAttribute('title', t(el.dataset.i18nTitle));
      el.setAttribute('aria-label', t(el.dataset.i18nTitle));
    });
    $$('.lang-btn').forEach((btn) => {
      const active = btn.dataset.lang === lang;
      btn.className = 'lang-btn px-3 py-1.5 transition-colors ' +
        (active ? 'bg-emerald-500/15 text-emerald-300' : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200');
      btn.setAttribute('aria-pressed', String(active));
    });
    renderDataSource();
  }

  function setLanguage(lang) {
    if (!I18N[lang] || lang === state.persisted.lang) return;
    state.persisted.lang = lang;
    savePersisted();
    applyLanguage();
    renderKpis();
    renderTable();
    renderCharts();
    if (state.activeId) renderDrawer();
  }

  function renderDataSource() {
    if (!state.dataSource) return;
    const badge = $('#data-source-badge');
    badge.classList.remove('hidden');
    badge.classList.add('inline-flex');
    $('#data-source-text').textContent = state.dataSource === 'live' ? t('dsLive') : t('dsEmbedded');
    $('#data-source-dot').className = 'pulse-dot h-1.5 w-1.5 rounded-full ' + (state.dataSource === 'live' ? 'bg-emerald-400' : 'bg-amber-400');
    const sbMode = $('#sb-mode');
    if (sbMode) sbMode.textContent = state.dataSource === 'live' ? 'fetch()' : 'embedded';
    const sbHost = $('#sb-host');
    if (sbHost) sbHost.textContent = window.location.host || 'local-file';
  }

  /* ================================================================
   * Reset
   * ================================================================ */
  function resetDemo() {
    if (!window.confirm(t('confirmReset'))) return;
    pendingNotes = null;
    const simIds = new Set(state.persisted.simulated.map((s) => s.id));
    if (simIds.size) state.incidents = state.incidents.filter((i) => !simIds.has(i.id));
    const lang = state.persisted.lang;
    try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* storage unavailable */ }
    state.persisted = defaultPersisted(lang);
    savePersisted();
    closeDrawer();
    applyFilters();
    renderKpis();
    toast(t('toastReset'), 'success');
  }

  function applyKpiFilter(mode) {
    state.filters.q = '';
    $('#search-input').value = '';
    if (mode === 'all') {
      state.filters.severity = 'all';
      state.filters.status = 'all';
    } else if (mode === 'Critical') {
      state.filters.severity = 'Critical';
      state.filters.status = 'all';
    } else {
      state.filters.severity = 'all';
      state.filters.status = mode;
    }
    $('#filter-severity').value = state.filters.severity;
    $('#filter-status').value = state.filters.status;
    applyFilters();
    window.location.hash = '#/incidents';
  }

  /* ================================================================
   * Event wiring
   * ================================================================ */
  function bindEvents() {
    const search = $('#search-input');
    const debouncedSearch = debounce(() => { state.filters.q = search.value; applyFilters(); }, 150);
    search.addEventListener('input', debouncedSearch);

    $('#filter-severity').addEventListener('change', (e) => { state.filters.severity = e.target.value; applyFilters(); });
    $('#filter-status').addEventListener('change', (e) => { state.filters.status = e.target.value; applyFilters(); });

    $('#btn-clear-filters').addEventListener('click', () => {
      state.filters = { q: '', severity: 'all', status: 'all' };
      search.value = '';
      $('#filter-severity').value = 'all';
      $('#filter-status').value = 'all';
      applyFilters();
    });

    $$('.kpi-card[data-kpi-filter]').forEach((card) => {
      card.addEventListener('click', () => applyKpiFilter(card.dataset.kpiFilter));
      card.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          applyKpiFilter(card.dataset.kpiFilter);
        }
      });
    });

    $$('.sort-btn').forEach((btn) => btn.addEventListener('click', () => {
      const key = btn.dataset.sort;
      if (state.sort.key === key) state.sort.dir = state.sort.dir === 'asc' ? 'desc' : 'asc';
      else state.sort = { key, dir: key === 'id' || key === 'title' ? 'asc' : 'desc' };
      applyFilters();
    }));

    const tbody = $('#incident-tbody');
    tbody.addEventListener('change', (e) => {
      const sel = e.target.closest('select[data-status-for]');
      if (sel) setStatus(sel.dataset.statusFor, sel.value);
    });
    tbody.addEventListener('click', (e) => {
      if (e.target.closest('select, a, button, input')) return;
      const row = e.target.closest('tr[data-id]');
      if (row) openDrawer(row.dataset.id);
    });
    tbody.addEventListener('keydown', (e) => {
      if (e.target.matches('select')) return;
      const row = e.target.closest('tr[data-id]');
      if (!row) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openDrawer(row.dataset.id);
      } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const next = e.key === 'ArrowDown' ? row.nextElementSibling : row.previousElementSibling;
        if (next && next.dataset.id) next.focus();
      }
    });

    // Drawer
    $('#drawer-close').addEventListener('click', closeDrawer);
    $('#drawer-overlay').addEventListener('click', closeDrawer);
    $('#drawer-status').addEventListener('change', (e) => { if (state.activeId) setStatus(state.activeId, e.target.value); });

    $('#playbook-phases').addEventListener('change', (e) => {
      const box = e.target.closest('input[data-pb-key]');
      if (!box || !state.activeId) return;
      const id = state.activeId;
      const checks = state.persisted.playbook[id] || {};
      if (box.checked) checks[box.dataset.pbKey] = new Date().toISOString();
      else delete checks[box.dataset.pbKey];
      if (Object.keys(checks).length) state.persisted.playbook[id] = checks;
      else delete state.persisted.playbook[id];
      savePersisted();
      renderPlaybook(findIncident(id));
      const restored = document.getElementById('pb-' + box.dataset.pbKey);
      if (restored) restored.focus();
    });

    $('#drawer-notes').addEventListener('input', (e) => {
      if (!state.activeId) return;
      pendingNotes = { id: state.activeId, value: e.target.value };
      $('#notes-status').textContent = t('notesSaving');
      debouncedSaveNotes();
    });
    $('#drawer-notes').addEventListener('blur', flushNotes);

    $('#btn-copy-raw').addEventListener('click', async () => {
      const inc = findIncident(state.activeId);
      if (!inc) return;
      const text = JSON.stringify(inc.raw_log, null, 2);
      const label = $('#btn-copy-raw-label');
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          const ok = document.execCommand('copy');
          ta.remove();
          if (!ok) throw new Error('execCommand failed');
        }
        label.textContent = t('copied');
      } catch (err) {
        label.textContent = t('copyFailed');
      }
      setTimeout(() => { label.textContent = t('copy'); }, 1600);
    });

    // Focus trap + Esc for the drawer
    document.addEventListener('keydown', (e) => {
      if (!state.activeId) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        closeDrawer();
        return;
      }
      if (e.key === 'Tab') {
        const panel = $('#drawer-panel');
        const focusables = $$('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])', panel)
          .filter((el) => !el.disabled && el.offsetParent !== null);
        if (!focusables.length) return;
        const first = focusables[0];
        const lastEl = focusables[focusables.length - 1];
        if (e.shiftKey && (document.activeElement === first || document.activeElement === panel)) {
          e.preventDefault();
          lastEl.focus();
        } else if (!e.shiftKey && document.activeElement === lastEl) {
          e.preventDefault();
          first.focus();
        }
      }
    });

    // Export, simulate, reset, language
    const expJson = $('#btn-export-json');
    if (expJson) expJson.addEventListener('click', () => exportData('json'));
    const expCsv = $('#btn-export-csv');
    if (expCsv) expCsv.addEventListener('click', () => exportData('csv'));
    const simBtn = $('#btn-simulate');
    if (simBtn) simBtn.addEventListener('click', () => simulateIncomingAlert());
    $('#btn-reset').addEventListener('click', resetDemo);
    $$('.lang-btn').forEach((btn) => btn.addEventListener('click', () => setLanguage(btn.dataset.lang)));

    // Pivot filter from drawer (IP / Asset)
    $('#drawer-meta').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-pivot]');
      if (!btn) return;
      const q = btn.dataset.pivot;
      closeDrawer();
      state.filters = { q, severity: 'all', status: 'all' };
      search.value = q;
      $('#filter-severity').value = 'all';
      $('#filter-status').value = 'all';
      applyFilters();
      window.location.hash = '#/incidents';
    });

    // Global '/' shortcut to focus search
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && !state.activeId && !e.target.matches('input, textarea, select')) {
        e.preventDefault();
        window.location.hash = '#/incidents';
        setTimeout(() => search.focus(), 40);
      }
    });

    // Sync state across tabs
    window.addEventListener('storage', (e) => {
      if (e.key !== STORAGE_KEY) return;
      state.persisted = loadPersisted();
      applyLanguage();
      applyFilters();
      renderKpis();
      if (state.activeId) renderDrawer();
    });

    window.addEventListener('beforeunload', flushNotes);
  }

  function startClock() {
    const el = $('#live-clock');
    const dateEl = $('#live-date');
    const tick = () => {
      const now = new Date();
      el.textContent = now.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
      if (dateEl) {
        dateEl.textContent = now.toLocaleDateString(locale(), { weekday: 'short', day: 'numeric', month: 'short' });
      }
    };
    tick();
    setInterval(tick, 1000);
    // Refresh time-relative KPIs and chart buckets every minute.
    setInterval(() => { renderKpis(); renderCharts(); }, 60 * 1000);
  }

  /* ================================================================
   * Public API (consumed by assets/js/agent.js & views.js)
   * ================================================================ */
  let appReady = false;
  const readyCallbacks = [];
  const updateCallbacks = [];

  window.SOCApp = {
    incidents: () => state.incidents.slice(),
    status: getStatus,
    setStatus,
    lang: () => state.persisted.lang,
    open: openDrawer,
    simulate: simulateIncomingAlert,
    toast,
    severityBadge,
    formatDateTime,
    playbooks: PLAYBOOKS,
    whenReady: (cb) => { if (appReady) cb(); else readyCallbacks.push(cb); },
    onUpdate: (cb) => { updateCallbacks.push(cb); },
    notifyUpdate: () => { updateCallbacks.forEach((cb) => { try { cb(); } catch (e) { console.error(e); } }); },
    filter: (f) => {
      state.filters = { q: f.q || '', severity: f.severity || 'all', status: f.status || 'all' };
      $('#search-input').value = state.filters.q;
      $('#filter-severity').value = state.filters.severity;
      $('#filter-status').value = state.filters.status;
      applyFilters();
      window.location.hash = '#/incidents';
    },
    /** Next unchecked playbook steps, localised: [{phase, text}] */
    playbookNext: (inc, n) => {
      const pb = getPlaybook(inc);
      const checks = state.persisted.playbook[inc.id] || {};
      const lang = state.persisted.lang;
      const out = [];
      PHASES.forEach((phase) => {
        (pb[phase] || []).forEach((step, idx) => {
          if (!checks[phase + '-' + idx]) out.push({ phase: t('phase_' + phase), text: step[lang] || step.en });
        });
      });
      return out.slice(0, n || 3);
    },
    playbookName: (inc) => getPlaybook(inc).name,
    playbookProgress
  };

  /* ================================================================
   * Bootstrap
   * ================================================================ */
  async function init() {
    applyLanguage();
    bindEvents();
    startClock();
    initCharts();
    try {
      const data = await loadIncidents();
      const base = normalizeIncidents(data);
      const sim = (state.persisted.simulated || []).map(normalizeSingleIncident);
      state.incidents = sim.concat(base);
      renderDataSource();
      renderKpis();
      applyFilters();
      appReady = true;
      readyCallbacks.splice(0).forEach((cb) => { try { cb(); } catch (e) { console.error(e); } });
      if (state.dataSource === 'embedded') toast(t('toastFallback'), 'info');
    } catch (err) {
      console.error('[SOC] Failed to load incidents', err);
      $('#incident-tbody').innerHTML = '<tr><td colspan="8" class="px-4 py-14 text-center text-sm text-red-400">' + escapeHtml(t('toastLoadError')) + '</td></tr>';
      toast(t('toastLoadError'), 'error');
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
