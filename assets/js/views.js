/**
 * NEXUS // SOC — views.js
 * ---------------------------------------------------------------
 * Hash router + multi-view renderers:
 *  - #/overview   (KPIs, charts, top priority & agent summary)
 *  - #/incidents  (Full triage queue)
 *  - #/agents     (4-agent SOC AI team)
 *  - #/assistant  (Full-page AI assistant)
 *  - #/playbooks  (Master-detail Response Playbooks w/ CLI commands)
 *  - #/network    (Network attack surface & Threat Intel)
 *  - #/endpoints  (Affected endpoint inventory & attack-chain pivot)
 */
(function () {
  'use strict';

  const A = window.SOCApp;
  if (!A) return;

  const PB_STORAGE = 'nexus.playbooks.v1';
  const VIEWS = ['overview', 'incidents', 'agents', 'assistant', 'playbooks', 'network', 'endpoints'];
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = (v) => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const isTh = () => A.lang() === 'th';
  const tr = (en, th) => (isTh() ? th : en);

  const VIEW_TITLES = {
    overview: ['Overview', 'ภาพรวม'],
    incidents: ['Incidents Queue', 'คิวเหตุการณ์'],
    agents: ['Agent Team', 'ทีมเอเจนต์'],
    assistant: ['AI Assistant', 'ผู้ช่วย AI'],
    playbooks: ['Response Playbooks', 'แผนรับมือ'],
    network: ['Network Surface', 'เครือข่าย'],
    endpoints: ['Endpoints', 'ปลายทาง']
  };

  /* ================================================================
   * Master-Detail Playbook Library (NEXUS style w/ CLI commands)
   * ================================================================ */
  const PB_LIBRARY = [
    {
      id: 'c2-beacon',
      severity: 'Critical',
      eta: ['15–30 min', '15–30 นาที'],
      mitre: ['T1071.001', 'T1571'],
      title: ['Break C2 Beacon Loop', 'ตัดวงจร C2 Beacon'],
      summary: ['Host communicating with external C2 server on a regular interval', 'เครื่องติดต่อเซิร์ฟเวอร์สั่งการเป็นจังหวะสม่ำเสมอ'],
      goal: [
        'Stop malware C2 communication without destroying volatile memory evidence, and verify no secondary channel remains.',
        'หยุดการติดต่อของมัลแวร์โดยไม่ทำลายหลักฐาน และตรวจให้แน่ใจว่าไม่มีช่องทางสำรอง'
      ],
      steps: [
        {
          text: ['Identify the process holding the outbound 443/8443 socket', 'ระบุโพรเซสที่เปิดการเชื่อมต่อออกไปยังปลายทาง C2'],
          cmd: 'Get-NetTCPConnection -State Established | Select-Object LocalAddress,RemoteAddress,RemotePort,OwningProcess'
        },
        {
          text: ['Isolate the endpoint via EDR network containment', 'แยกเครื่องออกจากเครือข่ายชั่วคราวผ่าน EDR (Network Containment)']
        },
        {
          text: ['Block the C2 IP/domain at perimeter firewall and DNS sinkhole', 'บล็อก IP/โดเมน C2 ที่ไฟร์วอลล์ขอบเครือข่ายและ DNS Sinkhole'],
          cmd: 'nslookup cdn-static-assets.example'
        },
        {
          text: ['Inspect scheduled tasks and Run keys for persistence', 'ตรวจสอบ Scheduled Tasks และ Registry Run keys เพื่อหากลไกฝังตัว'],
          cmd: 'schtasks /query /fo LIST /v | findstr /i "TaskName Next"'
        },
        {
          text: ['Hunt for the same C2 IOCs across proxy & Zeek logs', 'ล่าภัยคุกคามด้วย IOC เดียวกันใน Proxy และ Zeek DNS logsทั่วองค์กร']
        },
        {
          text: ['Rotate cached credentials and reimage if integrity is uncertain', 'รีเซ็ตรหัสผ่านบนเครื่อง และพิจารณาติดตั้งระบบใหม่หากไม่มั่นใจความสมบูรณ์']
        }
      ]
    },
    {
      id: 'ransomware',
      severity: 'Critical',
      eta: ['Immediate', 'ทันที'],
      mitre: ['T1486', 'T1490'],
      title: ['Contain Ransomware Signal', 'รับมือสัญญาณ Ransomware'],
      summary: ['Mass file extension changes or shadow copy deletion detected', 'พบไฟล์ถูกเปลี่ยนนามสกุลหรือเนื้อหาถูกเข้ารหัสจำนวนมาก'],
      goal: [
        'Halt lateral encryption across SMB shares immediately, preserve ransom notes/hashes, and protect offline backups.',
        'หยุดการเข้ารหัสข้าม File Share ทันที เก็บหลักฐานสายพันธุ์ และปกป้องข้อมูลสำรองแบบ Offline'
      ],
      steps: [
        {
          text: ['Disconnect affected workstation and disable SMB share access', 'ตัดการเชื่อมต่อเครื่องต้นเหตุและปิดสิทธิ์เข้าถึง SMB File Share ทันที'],
          cmd: 'Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens'
        },
        {
          text: ['Check whether Volume Shadow Copies were targeted', 'ตรวจสอบว่ามีการสั่งลบ Volume Shadow Copy หรือไม่'],
          cmd: 'vssadmin list shadows'
        },
        {
          text: ['Disable the compromised user account in Active Directory', 'ระงับบัญชีผู้ใช้ที่ถูกยึดครองใน Active Directory ชั่วคราว']
        },
        {
          text: ['Collect sample hash and ransom note for strain identification', 'เก็บค่า SHA-256 และไฟล์เรียกค่าไถ่เพื่อระบุสายพันธุ์'],
          cmd: 'Get-FileHash -Algorithm SHA256 "D:\\Shares\\Finance\\*"'
        },
        {
          text: ['Escalate to Incident Commander & assess PDPA 72-hour notice', 'ยกระดับถึงผู้บัญชาการเหตุการณ์ และประเมินการแจ้งเหตุตาม PDPA ภายใน 72 ชม.']
        },
        {
          text: ['Restore affected shares from immutable/offline backups', 'กู้คืนข้อมูลจากชุดสำรองแบบ Immutable/Offline หลังยืนยันว่าสะอาด']
        }
      ]
    },
    {
      id: 'lsass-dump',
      severity: 'Critical',
      eta: ['20–40 min', '20–40 นาที'],
      mitre: ['T1003.001', 'T1558.003'],
      title: ['LSASS Credential Dumping', 'การดึงรหัสผ่านจาก LSASS'],
      summary: ['Suspicious process requested read access to lsass.exe memory', 'พบโพรเซสต้องสงสัยเข้าถึงหน่วยความจำของ lsass.exe'],
      goal: [
        'Contain credential exposure before attackers pivot laterally to Domain Controllers.',
        'ควบคุมการรั่วไหลของข้อมูลรับรองก่อนผู้โจมตีจะใช้สิทธิ์เคลื่อนที่ไปยัง Domain Controller'
      ],
      steps: [
        {
          text: ['Verify Sysmon Event ID 10 source image and grantedAccess mask', 'ตรวจ Sysmon Event ID 10 เพื่อดูโปรแกรมต้นทางและสิทธิ์ 0x1010'],
          cmd: 'wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=10)]]" /c:5 /f:text'
        },
        {
          text: ['Isolate the host and force-reset all accounts logged on', 'แยกเครื่องออกจากเครือข่ายและบังคับรีเซ็ตรหัสผ่านทุกบัญชีที่ล็อกอินค้างอยู่']
        },
        {
          text: ['Audit Event 4624 Type 3/10 & 4769 (Kerberoasting) on DC', 'ตรวจ Log 4624 และ 4769 บน Domain Controller เพื่อหาการใช้งานซ้ำ']
        },
        {
          text: ['Enable Credential Guard / RunAsPPL on endpoints', 'เปิดใช้งาน LSA Protection (RunAsPPL) และ Credential Guard']
        }
      ]
    },
    {
      id: 'brute-force',
      severity: 'High',
      eta: ['10–20 min', '10–20 นาที'],
      mitre: ['T1110.001', 'T1110.004'],
      title: ['SSH / VPN Brute Force', 'โจมตีเดารหัสผ่าน SSH / VPN'],
      summary: ['High-volume authentication failures from external IP', 'มีการลองเข้าสู่ระบบล้มเหลวจำนวนมากจาก IP ภายนอก'],
      goal: [
        'Confirm zero successful compromises after the burst, then block the attacking IP and enforce MFA.',
        'ยืนยันว่าไม่มีการล็อกอินสำเร็จหลังการยิงซ้ำ จากนั้นบล็อก IP ต้นทางและบังคับใช้ MFA'
      ],
      steps: [
        {
          text: ['Check auth logs for any "Accepted" login from the source IP', 'ตรวจ auth.log ว่ามีสถานะ Accepted จาก IP ผู้โจมตีหรือไม่'],
          cmd: 'grep "Accepted" /var/log/auth.log | tail -n 20'
        },
        {
          text: ['Block the source IP on perimeter firewall / fail2ban', 'บล็อก IP ต้นทางบน Firewall หรือ Fail2Ban']
        },
        {
          text: ['Reset passwords and enforce SSH key / MFA for targeted users', 'เปลี่ยนรหัสผ่านและบังคับใช้ SSH Key / MFA สำหรับบัญชีเป้าหมาย']
        }
      ]
    },
    {
      id: 'cloud-root',
      severity: 'Critical',
      eta: ['15 min', '15 นาที'],
      mitre: ['T1078.004', 'T1098.001'],
      title: ['Cloud Root / IAM Abuse', 'การใช้บัญชี Root / IAM ผิดปกติ'],
      summary: ['AWS Console login without MFA or unauthorized IAM key creation', 'พบการเข้าถึง AWS Console โดยไม่มี MFA หรือสร้าง Access Key แปลกปลอม'],
      goal: [
        'Revoke active sessions/keys immediately and audit every CloudTrail API call made by the identity.',
        'เพิกถอน Session/Access Key ทันที และตรวจสอบทุก API Call ใน CloudTrail'
      ],
      steps: [
        {
          text: ['Revoke active IAM sessions and deactivate new access keys', 'เพิกถอน Session ที่ใช้งานอยู่และปิด Access Key ที่ถูกสร้างใหม่'],
          cmd: 'aws iam list-access-keys --user-name svc-legacy-ci'
        },
        {
          text: ['Enforce hardware MFA on root and rotate account secrets', 'บังคับใช้ Hardware MFA กับบัญชี Root และหมุนเวียน Secret ทั้งหมด']
        },
        {
          text: ['Inspect CloudTrail for new EC2/IAM/S3 changes', 'ตรวจสอบ CloudTrail ย้อนหลังเพื่อดูว่ามีการสร้างหรือแก้ไขทรัพยากรใดบ้าง']
        }
      ]
    }
  ];

  let pbState = loadPbState();
  let activePbId = PB_LIBRARY[0].id;

  function loadPbState() {
    try { return JSON.parse(localStorage.getItem(PB_STORAGE) || '{}') || {}; } catch (e) { return {}; }
  }
  function savePbState() {
    try { localStorage.setItem(PB_STORAGE, JSON.stringify(pbState)); } catch (e) { /* ignore */ }
  }

  /* ================================================================
   * Router & Sidebar
   * ================================================================ */
  function currentView() {
    const h = window.location.hash.replace(/^#\/?/, '').split('?')[0].trim();
    return VIEWS.includes(h) ? h : 'overview';
  }

  function route() {
    const view = currentView();
    $$('[data-view]').forEach((el) => el.classList.toggle('hidden', el.dataset.view !== view));
    $$('[data-nav]').forEach((a) => a.classList.toggle('active', a.dataset.nav === view));
    const titles = VIEW_TITLES[view] || ['Overview', 'ภาพรวม'];
    const bc = $('#top-breadcrumb');
    if (bc) bc.textContent = isTh() ? titles[1] : titles[0];
    closeSidebar();
    renderView(view);
  }

  function openSidebar() {
    $('#sidebar').classList.remove('-translate-x-full');
    $('#sidebar-backdrop').classList.remove('hidden');
  }
  function closeSidebar() {
    $('#sidebar').classList.add('-translate-x-full');
    $('#sidebar-backdrop').classList.add('hidden');
  }

  function renderView(view) {
    if (view === 'overview') renderOverviewExtra();
    else if (view === 'agents') renderAgentsView();
    else if (view === 'playbooks') renderPlaybooksView();
    else if (view === 'network') renderNetworkView();
    else if (view === 'endpoints') renderEndpointsView();
  }

  /* ================================================================
   * Overview Extra Bento
   * ================================================================ */
  function renderOverviewExtra() {
    const listEl = $('#overview-top-list');
    const agentEl = $('#overview-agent-cards');
    if (!listEl || !agentEl) return;

    const all = A.incidents();
    const un = all.filter((i) => A.status(i) !== 'Resolved');
    const rankSev = { Critical: 4, High: 3, Medium: 2, Low: 1 };
    const top = un.slice().sort((a, b) => rankSev[b.severity] - rankSev[a.severity] || b._ts - a._ts).slice(0, 4);

    listEl.innerHTML = top.length ? top.map((inc) =>
      '<button type="button" data-open-inc="' + esc(inc.id) + '" class="flex w-full items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-[#06090e] px-3.5 py-2.5 text-left transition hover:border-emerald-500/40">' +
        '<div class="min-w-0">' +
          '<div class="flex items-center gap-2"><span class="font-mono text-xs font-semibold text-emerald-300">' + esc(inc.id) + '</span>' + A.severityBadge(inc.severity) + '</div>' +
          '<p class="mt-1 truncate text-xs font-medium text-slate-200">' + esc(inc.title) + '</p>' +
        '</div>' +
        '<span class="shrink-0 font-mono text-[11px] text-slate-500">' + esc(inc.asset.hostname) + '</span>' +
      '</button>'
    ).join('') : '<p class="text-xs text-slate-500">' + tr('All incidents resolved.', 'แก้ไขเหตุการณ์ครบทั้งหมดแล้ว') + '</p>';

    const agents = [
      { name: 'Triage Analyst', st: 'ACTIVE', prompt: tr('summary', 'สรุปสถานการณ์'), desc: tr('Prioritizes 0–100 risk', 'จัดลำดับความเสี่ยง 0–100') },
      { name: 'Threat Hunter', st: 'ACTIVE', prompt: 'attack chain hr-ws-033', desc: tr('Traces lateral chains', 'ไล่ Attack Chain ข้ามเครื่อง') },
      { name: 'Playbook Advisor', st: 'READY', prompt: tr('analyze INC-1003', 'วิเคราะห์ INC-1003'), desc: tr('Suggests containment steps', 'แนะนำขั้นตอนรับมือ') },
      { name: 'Action Executor', st: 'GUARDED', prompt: 'help', desc: tr('Human-in-the-loop actions', 'เปลี่ยนสถานะเมื่อสั่ง') }
    ];
    agentEl.innerHTML = agents.map((ag) =>
      '<button type="button" data-run-prompt="' + esc(ag.prompt) + '" class="rounded-xl border border-slate-800/80 bg-[#06090e] p-3 text-left transition hover:border-emerald-500/40">' +
        '<div class="flex items-center justify-between gap-2"><span class="text-xs font-semibold text-white">' + esc(ag.name) + '</span>' +
        '<span class="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">' + ag.st + '</span></div>' +
        '<p class="mt-1 text-[11px] text-slate-400">' + esc(ag.desc) + '</p>' +
      '</button>'
    ).join('');
  }

  /* ================================================================
   * View 3: Agent Team
   * ================================================================ */
  function renderAgentsView() {
    const grid = $('#agents-grid');
    if (!grid) return;
    const all = A.incidents();
    const un = all.filter((i) => A.status(i) !== 'Resolved').length;
    const th = window.SOCAgent && window.SOCAgent.topHost ? window.SOCAgent.topHost(all) : null;

    const cards = [
      {
        code: 'AGENT-01 // TRIAGE',
        name: ['Triage Analyst Agent', 'เอเจนต์คัดกรองความเสี่ยง (Triage)'],
        status: 'ACTIVE',
        metric: un + ' ' + tr('unresolved', 'เคสค้าง'),
        desc: ['Calculates 0–100 risk scores from severity, status, Wazuh rule level, and host correlation.', 'คำนวณคะแนนความเสี่ยง 0–100 จากระดับความรุนแรง สถานะ Rule Level และความเชื่อมโยงข้ามเครื่อง'],
        prompt: tr('top priority', 'เรื่องเร่งด่วน'),
        cta: ['Run Priority Queue', 'จัดลำดับเรื่องเร่งด่วน']
      },
      {
        code: 'AGENT-02 // CORRELATOR',
        name: ['Threat Hunter & Chain Agent', 'เอเจนต์ไล่ลำดับการบุกรุก (Hunter)'],
        status: 'ACTIVE',
        metric: th ? th.host + ' (' + th.n + ')' : '—',
        desc: ['Reconstructs multi-stage MITRE ATT&CK chains across a host or IP (Cred Access → C2 → Impact).', 'เชื่อมโยงเหตุการณ์หลายช่วงบนเครื่องหรือ IP เดียวกันเพื่อดูเส้นทางการโจมตีทั้งหมด'],
        prompt: th ? 'attack chain ' + th.host : 'attack chain hr-ws-033',
        cta: ['Trace Attack Chain', 'ไล่ Attack Chain']
      },
      {
        code: 'AGENT-03 // ADVISOR',
        name: ['Playbook Advisor Agent', 'เอเจนต์แนะนำแผนรับมือ (Advisor)'],
        status: 'READY',
        metric: PB_LIBRARY.length + ' ' + tr('playbooks', 'แผนรับมือ'),
        desc: ['Maps each incident category to NIST SP 800-61 containment, eradication, and recovery steps.', 'จับคู่ประเภทเหตุการณ์กับขั้นตอน Containment, Eradication และ Recovery พร้อมคำสั่งตรวจสอบ'],
        prompt: tr('analyze INC-1003', 'วิเคราะห์ INC-1003'),
        cta: ['Analyze Top Case', 'วิเคราะห์ INC-1003']
      },
      {
        code: 'AGENT-04 // GUARDED ACTION',
        name: ['Human-in-the-Loop Executor', 'เอเจนต์สั่งงานแบบมีผู้ควบคุม'],
        status: 'READ-ONLY',
        metric: tr('Local Storage', 'บันทึกในเครื่อง'),
        desc: ['Applies status transitions and queue filters only when explicitly instructed by the analyst.', 'เปลี่ยนสถานะหรือกรองตารางเฉพาะเมื่อนักวิเคราะห์สั่งงาน ไม่รันคำสั่งระบบอัตโนมัติ'],
        prompt: tr('summary', 'สรุปสถานการณ์'),
        cta: ['Generate Situation Brief', 'สรุปสถานการณ์รวม']
      }
    ];

    grid.innerHTML = cards.map((c) =>
      '<article class="flex flex-col justify-between rounded-2xl border border-slate-800/90 bg-[#0b111a] p-5">' +
        '<div>' +
          '<div class="flex items-center justify-between gap-2">' +
            '<span class="font-mono text-[11px] text-emerald-400">' + c.code + '</span>' +
            '<span class="rounded-full bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300 ring-1 ring-emerald-500/30">' + c.status + '</span>' +
          '</div>' +
          '<h2 class="mt-2 text-base font-semibold text-white">' + esc(c.name[isTh() ? 1 : 0]) + '</h2>' +
          '<p class="mt-1.5 text-xs leading-relaxed text-slate-400">' + esc(c.desc[isTh() ? 1 : 0]) + '</p>' +
        '</div>' +
        '<div class="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3">' +
          '<span class="font-mono text-xs text-slate-400">' + esc(c.metric) + '</span>' +
          '<button type="button" data-run-prompt="' + esc(c.prompt) + '" class="rounded-lg bg-emerald-600/20 px-3 py-1.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/40 transition hover:bg-emerald-600/30">' +
            esc(c.cta[isTh() ? 1 : 0]) + ' →</button>' +
        '</div>' +
      '</article>'
    ).join('');
  }

  /* ================================================================
   * View 5: Response Playbooks (NEXUS 2-pane)
   * ================================================================ */
  function sevPill(sev) {
    if (sev === 'Critical') return '<span class="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2 py-0.5 text-[11px] font-semibold text-red-300 ring-1 ring-red-500/40"><span class="h-1.5 w-1.5 rounded-full bg-red-500"></span>' + tr('Critical', 'วิกฤต') + '</span>';
    return '<span class="inline-flex items-center gap-1 rounded-full bg-orange-500/15 px-2 py-0.5 text-[11px] font-semibold text-orange-300 ring-1 ring-orange-500/40"><span class="h-1.5 w-1.5 rounded-full bg-orange-500"></span>' + tr('High', 'สูง') + '</span>';
  }

  function pbDoneCount(pb) {
    const map = pbState[pb.id] || {};
    return pb.steps.reduce((acc, _, i) => acc + (map[i] ? 1 : 0), 0);
  }

  function renderPlaybooksView() {
    const listEl = $('#pb-list');
    const detailEl = $('#pb-detail');
    const globalEl = $('#pb-global-progress');
    if (!listEl || !detailEl) return;

    let totalSteps = 0;
    let totalDone = 0;
    PB_LIBRARY.forEach((pb) => { totalSteps += pb.steps.length; totalDone += pbDoneCount(pb); });
    if (globalEl) globalEl.textContent = tr('Completed ' + totalDone + '/' + totalSteps + ' steps', 'ทำแล้ว ' + totalDone + '/' + totalSteps + ' ขั้นตอน');

    listEl.innerHTML = PB_LIBRARY.map((pb) => {
      const done = pbDoneCount(pb);
      const pct = Math.round((done / pb.steps.length) * 100);
      const active = pb.id === activePbId;
      return '<button type="button" data-select-pb="' + esc(pb.id) + '" class="pb-card w-full rounded-2xl border border-slate-800 bg-[#0b111a] p-4 text-left transition hover:border-emerald-500/40' + (active ? ' active' : '') + '">' +
        '<div class="flex items-center justify-between gap-2">' + sevPill(pb.severity) +
        '<span class="font-mono text-[11px] text-slate-400">⏱ ' + esc(pb.eta[isTh() ? 1 : 0]) + ' ›</span></div>' +
        '<h3 class="mt-2.5 text-sm font-semibold text-white">' + esc(pb.title[isTh() ? 1 : 0]) + '</h3>' +
        '<p class="mt-1 text-xs text-slate-400">' + esc(pb.summary[isTh() ? 1 : 0]) + '</p>' +
        '<div class="mt-3 flex items-center gap-3">' +
          '<div class="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800"><div class="h-full rounded-full bg-emerald-500 transition-all" style="width:' + pct + '%"></div></div>' +
          '<span class="font-mono text-[11px] text-slate-400">' + done + '/' + pb.steps.length + ' ' + tr('steps', 'ขั้นตอน') + '</span>' +
        '</div></button>';
    }).join('');

    const cur = PB_LIBRARY.find((p) => p.id === activePbId) || PB_LIBRARY[0];
    const done = pbDoneCount(cur);
    const pct = Math.round((done / cur.steps.length) * 100);
    const checks = pbState[cur.id] || {};

    detailEl.innerHTML =
      '<div class="flex flex-wrap items-center gap-2">' +
        sevPill(cur.severity) +
        '<span class="rounded-full border border-slate-700 bg-[#06090e] px-2.5 py-0.5 text-[11px] text-slate-300">' + tr('Est. ', 'คาดใช้เวลา ') + esc(cur.eta[isTh() ? 1 : 0]) + '</span>' +
        cur.mitre.map((m) => '<span class="rounded-md bg-violet-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-violet-300 ring-1 ring-violet-500/30">' + esc(m) + '</span>').join('') +
      '</div>' +
      '<h2 class="mt-3 text-xl font-bold text-white">' + esc(cur.title[isTh() ? 1 : 0]) + '</h2>' +
      '<p class="mt-1 text-xs text-slate-400">' + esc(cur.summary[isTh() ? 1 : 0]) + '</p>' +
      '<div class="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-100">' +
        '<span class="font-semibold text-emerald-300">' + tr('Objective: ', 'เป้าหมาย: ') + '</span>' + esc(cur.goal[isTh() ? 1 : 0]) +
      '</div>' +
      '<div class="mt-4">' +
        '<div class="mb-1.5 flex items-center justify-between text-xs"><span class="text-slate-400">' + tr('Progress', 'ความคืบหน้า') + '</span>' +
        '<span class="font-mono text-emerald-300">' + done + '/' + cur.steps.length + ' · ' + pct + '%</span></div>' +
        '<div class="h-2 w-full overflow-hidden rounded-full bg-slate-800"><div class="h-full rounded-full bg-gradient-to-r from-emerald-500 to-lime-400 transition-all" style="width:' + pct + '%"></div></div>' +
      '</div>' +
      '<ol class="mt-5 space-y-2.5">' +
        cur.steps.map((st, idx) => {
          const checked = !!checks[idx];
          return '<li class="rounded-xl border border-slate-800 bg-[#06090e] p-3">' +
            '<label class="flex cursor-pointer items-start gap-3">' +
              '<input type="checkbox" data-pb-step="' + idx + '"' + (checked ? ' checked' : '') + ' class="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-slate-600 bg-slate-900 accent-emerald-500" />' +
              '<span class="text-sm leading-snug ' + (checked ? 'text-slate-500 line-through' : 'text-slate-200') + '">' + (idx + 1) + '. ' + esc(st.text[isTh() ? 1 : 0]) + '</span>' +
            '</label>' +
            (st.cmd ? '<div class="mt-2 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d14] px-3 py-2 font-mono text-[11px] text-emerald-300">' +
              '<code class="overflow-x-auto whitespace-nowrap">' + esc(st.cmd) + '</code>' +
              '<button type="button" data-copy-cmd="' + esc(st.cmd) + '" class="shrink-0 rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-300 hover:bg-slate-800">' + tr('Copy', 'คัดลอก') + '</button></div>' : '') +
          '</li>';
        }).join('') +
      '</ol>';
  }

  /* ================================================================
   * View 6: Network Surface
   * ================================================================ */
  function isPublicIp(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || '')) return false;
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }

  function renderNetworkView() {
    const sumEl = $('#network-summary');
    const tbody = $('#network-tbody');
    if (!sumEl || !tbody) return;
    const all = A.incidents();
    const byIp = {};
    const rank = { Critical: 4, High: 3, Medium: 2, Low: 1 };

    all.forEach((inc) => {
      const ip = inc.src_ip || '—';
      if (!byIp[ip]) byIp[ip] = { ip, count: 0, maxSev: 'Low' };
      byIp[ip].count += 1;
      if (rank[inc.severity] > rank[byIp[ip].maxSev]) byIp[ip].maxSev = inc.severity;
    });
    const rows = Object.values(byIp).sort((a, b) => rank[b.maxSev] - rank[a.maxSev] || b.count - a.count);
    const pubCount = rows.filter((r) => isPublicIp(r.ip)).length;

    sumEl.innerHTML = [
      [tr('Unique Source IPs', 'IP ต้นทางทั้งหมด'), rows.length, 'text-white'],
      [tr('External / Public IPs', 'IP ภายนอก (Public)'), pubCount, 'text-amber-300'],
      [tr('Internal Lateral Sources', 'IP ภายในที่ต้องสงสัย'), rows.length - pubCount, 'text-red-300']
    ].map(([l, v, cls]) =>
      '<div class="rounded-2xl border border-slate-800/90 bg-[#0b111a] p-4"><p class="text-xs text-slate-400">' + l + '</p><p class="mt-2 font-mono text-2xl font-bold ' + cls + '">' + v + '</p></div>'
    ).join('');

    tbody.innerHTML = rows.map((r) => {
      const pub = isPublicIp(r.ip);
      const enc = encodeURIComponent(r.ip);
      const intel = pub
        ? '<a href="https://www.virustotal.com/gui/ip-address/' + enc + '" target="_blank" rel="noopener noreferrer" class="mr-1 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300 hover:bg-sky-500/20">VT ↗</a>' +
          '<a href="https://www.abuseipdb.com/check/' + enc + '" target="_blank" rel="noopener noreferrer" class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300 hover:bg-sky-500/20">AbuseIPDB ↗</a>'
        : '<span class="text-xs text-slate-500">RFC1918</span>';
      return '<tr class="hover:bg-slate-800/40">' +
        '<td class="px-4 py-3 font-mono text-xs text-emerald-300">' + esc(r.ip) + '</td>' +
        '<td class="px-4 py-3 text-xs">' + (pub ? '<span class="rounded bg-amber-500/15 px-2 py-0.5 text-amber-300">External</span>' : '<span class="rounded bg-sky-500/15 px-2 py-0.5 text-sky-300">Internal</span>') + '</td>' +
        '<td class="px-4 py-3 font-mono text-xs text-slate-200">' + r.count + '</td>' +
        '<td class="px-4 py-3">' + A.severityBadge(r.maxSev) + '</td>' +
        '<td class="px-4 py-3">' + intel + '</td>' +
        '<td class="px-4 py-3"><button type="button" data-filter-q="' + esc(r.ip) + '" class="rounded bg-emerald-500/10 px-2 py-1 text-xs text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/20">' + tr('Filter Queue', 'ดูในคิว') + '</button></td>' +
      '</tr>';
    }).join('');
  }

  /* ================================================================
   * View 7: Endpoints Inventory
   * ================================================================ */
  function renderEndpointsView() {
    const grid = $('#endpoints-grid');
    if (!grid) return;
    const all = A.incidents();
    const byHost = {};
    const rank = { Critical: 4, High: 3, Medium: 2, Low: 1 };

    all.forEach((inc) => {
      const h = inc.asset.hostname || 'unknown';
      if (!byHost[h]) byHost[h] = { hostname: h, ip: inc.asset.ip, os: inc.asset.os, count: 0, open: 0, maxSev: 'Low' };
      byHost[h].count += 1;
      if (A.status(inc) !== 'Resolved') byHost[h].open += 1;
      if (rank[inc.severity] > rank[byHost[h].maxSev]) byHost[h].maxSev = inc.severity;
    });

    const hosts = Object.values(byHost).sort((a, b) => rank[b.maxSev] - rank[a.maxSev] || b.open - a.open || b.count - a.count);
    grid.innerHTML = hosts.map((ep) =>
      '<article class="rounded-2xl border border-slate-800/90 bg-[#0b111a] p-4">' +
        '<div class="flex items-start justify-between gap-2">' +
          '<div><h2 class="font-mono text-sm font-bold text-white">' + esc(ep.hostname) + '</h2>' +
          '<p class="font-mono text-[11px] text-slate-400">' + esc(ep.ip) + ' · ' + esc(ep.os) + '</p></div>' +
          A.severityBadge(ep.maxSev) +
        '</div>' +
        '<div class="mt-3 flex items-center justify-between text-xs text-slate-400">' +
          '<span>' + tr('Alerts: ', 'แจ้งเตือน: ') + '<b class="text-white">' + ep.count + '</b> (' + ep.open + ' ' + tr('open', 'ค้าง') + ')</span>' +
          '<div class="flex gap-1.5">' +
            '<button type="button" data-filter-q="' + esc(ep.hostname) + '" class="rounded bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700">' + tr('Queue', 'ดูคิว') + '</button>' +
            '<button type="button" data-run-prompt="attack chain ' + esc(ep.hostname) + '" class="rounded bg-emerald-500/15 px-2 py-1 text-[11px] text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25">AI Chain</button>' +
          '</div>' +
        '</div>' +
      '</article>'
    ).join('');
  }

  /* ================================================================
   * Init & Global Events
   * ================================================================ */
  function init() {
    window.addEventListener('hashchange', route);
    $('#btn-sidebar-toggle').addEventListener('click', openSidebar);
    $('#sidebar-backdrop').addEventListener('click', closeSidebar);

    // Scan Now button
    const scanBtn = $('#btn-scan');
    if (scanBtn) {
      scanBtn.addEventListener('click', () => {
        const icon = $('#scan-icon');
        if (icon) icon.classList.add('animate-spin');
        setTimeout(() => {
          if (icon) icon.classList.remove('animate-spin');
          const un = A.incidents().filter((i) => A.status(i) !== 'Resolved').length;
          A.toast(tr('Telemetry scan complete — ' + un + ' active alerts across endpoints.', 'สแกนระบบเสร็จสิ้น — พบ ' + un + ' เหตุการณ์ที่ยังไม่ปิด'), 'info');
        }, 550);
      });
    }

    // Inject Scenario dropdown
    const injectBtn = $('#btn-inject-menu');
    const injectMenu = $('#inject-dropdown');
    if (injectBtn && injectMenu) {
      injectBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        injectMenu.classList.toggle('hidden');
      });
      injectMenu.addEventListener('click', (e) => {
        const opt = e.target.closest('button[data-inject]');
        if (!opt) return;
        injectMenu.classList.add('hidden');
        A.simulate(Number(opt.dataset.inject));
      });
      document.addEventListener('click', () => injectMenu.classList.add('hidden'));
    }

    // Delegated clicks across new views
    document.addEventListener('click', (e) => {
      const promptBtn = e.target.closest('button[data-run-prompt]');
      if (promptBtn && window.SOCAgent) {
        window.SOCAgent.ask(promptBtn.dataset.runPrompt);
        return;
      }
      const filterBtn = e.target.closest('button[data-filter-q]');
      if (filterBtn) {
        A.filter({ q: filterBtn.dataset.filterQ, severity: 'all', status: 'all' });
        return;
      }
      const pbSelect = e.target.closest('button[data-select-pb]');
      if (pbSelect) {
        activePbId = pbSelect.dataset.selectPb;
        renderPlaybooksView();
        return;
      }
      const copyCmd = e.target.closest('button[data-copy-cmd]');
      if (copyCmd) {
        navigator.clipboard && navigator.clipboard.writeText(copyCmd.dataset.copyCmd);
        A.toast(tr('Command copied to clipboard.', 'คัดลอกคำสั่งแล้ว'), 'success');
      }
    });

    // Playbook step checkboxes
    const pbDetail = $('#pb-detail');
    if (pbDetail) {
      pbDetail.addEventListener('change', (e) => {
        const box = e.target.closest('input[data-pb-step]');
        if (!box) return;
        const map = pbState[activePbId] || {};
        if (box.checked) map[box.dataset.pbStep] = true;
        else delete map[box.dataset.pbStep];
        pbState[activePbId] = map;
        savePbState();
        renderPlaybooksView();
      });
    }

    // Re-render current view on data or language update
    if (A.onUpdate) A.onUpdate(() => renderView(currentView()));
    $$('.lang-btn').forEach((b) => b.addEventListener('click', () => setTimeout(route, 0)));

    // Deep-link to ?agent=...
    const params = new URLSearchParams(window.location.search);
    if (params.get('agent') && !window.location.hash) window.location.hash = '#/assistant';

    route();
  }

  A.whenReady(init);
})();
