/**
 * SOC AI Agent — agent.js
 * ---------------------------------------------------------------
 * A local, offline "agent" embedded in the dashboard. It reasons over the
 * incident data in the browser (no API key, no network calls, no data leaves
 * the machine) and can both ANSWER and ACT:
 *
 *   READ : situation summary, risk-ranked priority queue, per-incident analysis,
 *          attack-chain reconstruction per host, playbook next-steps
 *   ACT  : change incident status, filter the triage queue, open the drawer
 *
 * Risk score (0-100) = severity + status + Wazuh rule level + related alerts
 *                      on the same host/IP + public-source bonus.
 *
 * Understands English and Thai prompts. Depends on window.SOCApp (app.js).
 */
(function () {
  'use strict';

  const A = window.SOCApp;
  if (!A) return;

  /* ---------------- helpers ---------------- */
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const isTh = () => A.lang() === 'th';
  const tr = (en, th) => (isTh() ? th : en);
  const $ = (sel, root) => (root || document).querySelector(sel);

  const SEV_W = { Critical: 45, High: 32, Medium: 18, Low: 6 };
  const ST_W = { Open: 25, Investigating: 15, Contained: 5, Resolved: 0 };

  function isPublicIp(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || '')) return false;
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }

  const entities = (inc) => [inc.asset.hostname, inc.asset.ip, inc.src_ip]
    .filter((v) => v && v !== '—').map((v) => String(v).toLowerCase());

  function related(inc, all) {
    const mine = entities(inc);
    return all.filter((o) => o.id !== inc.id && entities(o).some((e) => mine.includes(e)));
  }

  function risk(inc, all) {
    const status = A.status(inc);
    const lvl = (inc.raw_log && inc.raw_log.rule && Number(inc.raw_log.rule.level)) || 0;
    let s = SEV_W[inc.severity] + ST_W[status] + Math.min(lvl, 15) +
      Math.min(related(inc, all).length * 3, 12) + (isPublicIp(inc.src_ip) ? 3 : 0);
    if (status === 'Resolved') s = Math.min(s, 20);
    return Math.min(100, s);
  }

  const riskLabel = (s) => (s >= 80 ? 'Critical' : s >= 60 ? 'High' : s >= 40 ? 'Medium' : 'Low');
  const unresolved = (all) => all.filter((i) => A.status(i) !== 'Resolved');
  const hhmm = (ts) => new Date(ts).toLocaleTimeString(isTh() ? 'th-TH' : 'en-GB', { hour: '2-digit', minute: '2-digit', hour12: false });

  function ipToHost(all) {
    const map = {};
    all.forEach((i) => { if (i.asset.ip && i.asset.hostname) map[i.asset.ip] = i.asset.hostname; });
    return map;
  }

  function topHost(all) {
    const map = ipToHost(all);
    const count = {};
    unresolved(all).forEach((i) => {
      new Set([i.asset.hostname, map[i.src_ip]].filter(Boolean)).forEach((h) => { count[h] = (count[h] || 0) + 1; });
    });
    const sorted = Object.entries(count).sort((a, b) => b[1] - a[1]);
    return sorted.length ? { host: sorted[0][0], n: sorted[0][1] } : null;
  }

  /* ---------------- knowledge: short assessments per category ---------------- */
  const INSIGHT = {
    brute_force: ['Repeated authentication attempts from an external source. Risk is a successful login after many failures.', 'พบการลองยืนยันตัวตนซ้ำจากภายนอก ความเสี่ยงหลักคือมีการล็อกอินสำเร็จหลังล้มเหลวหลายครั้ง'],
    credential_access: ['Credential theft indicators. Assume exposed credentials and treat the host as compromised.', 'ตัวบ่งชี้การขโมยข้อมูลรับรอง ให้ถือว่ารหัสผ่านรั่วไหลและเครื่องถูกยึดครองแล้ว'],
    web_attack: ['Attack against a public-facing web app. Confirm whether the payload succeeded and check for web shells.', 'การโจมตีเว็บแอปที่เปิดสู่สาธารณะ ตรวจสอบว่าสำเร็จหรือไม่ และหา web shell'],
    malware: ['Malicious or suspicious execution on an endpoint. Isolate, then determine persistence and spread.', 'พบการรันโค้ดอันตราย/น่าสงสัยบนเครื่องปลายทาง ควรแยกเครื่อง แล้วหาตัวฝังตัวและการแพร่กระจาย'],
    recon: ['Scanning/discovery activity. Usually low impact alone, but internal scans imply a compromised host.', 'กิจกรรมสแกน/สำรวจระบบ โดยลำพังผลกระทบต่ำ แต่หากมาจากภายในแปลว่าเครื่องอาจถูกยึด'],
    ransomware: ['Ransomware behaviour — highest business impact. Disconnect shares immediately and escalate.', 'พฤติกรรม Ransomware ผลกระทบสูงสุดต่อธุรกิจ ตัดการเชื่อมต่อ share ทันทีและยกระดับเหตุการณ์'],
    phishing: ['Phishing delivery/execution. Identify every recipient and who opened the attachment.', 'ฟิชชิงที่ถูกส่ง/ถูกเปิด ต้องระบุผู้รับทุกคนและผู้ที่เปิดไฟล์แนบ'],
    c2: ['Command-and-control channel. The attacker likely has interactive access.', 'ช่องทางสั่งการ (C2) ผู้โจมตีน่าจะควบคุมเครื่องได้แล้ว'],
    lateral_movement: ['Movement between systems. Scope all hosts reachable with the abused account.', 'การเคลื่อนที่ข้ามระบบ ต้องประเมินทุกเครื่องที่บัญชีที่ถูกใช้เข้าถึงได้'],
    privilege_escalation: ['Privilege escalation / persistence. The attacker is entrenching — remove persistence before recovery.', 'การยกระดับสิทธิ์/ฝังตัว ผู้โจมตีกำลังวางรากฐาน ต้องลบ persistence ก่อนกู้คืน'],
    exfiltration: ['Possible data theft. Determine data classification and legal notification duty (PDPA).', 'อาจมีการขโมยข้อมูล ต้องระบุระดับชั้นข้อมูลและหน้าที่แจ้งเหตุตาม PDPA'],
    cloud_account: ['Cloud account misuse. Revoke sessions/keys and review CloudTrail for every action.', 'การใช้บัญชีคลาวด์ผิดปกติ เพิกถอน session/key และตรวจ CloudTrail ทุกการกระทำ']
  };
  const insight = (inc) => (INSIGHT[inc.category] || ['Review the raw log and follow the response playbook.', 'ตรวจสอบ raw log และทำตาม playbook'])[isTh() ? 1 : 0];

  /* ---------------- skills ---------------- */
  function summary(all) {
    const un = unresolved(all);
    const cnt = (s) => all.filter((i) => A.status(i) === s).length;
    const critHigh = un.filter((i) => i.severity === 'Critical' || i.severity === 'High').length;
    const critOpen = un.filter((i) => i.severity === 'Critical').length;
    const tactics = {};
    un.forEach((i) => { tactics[i.mitre.tactic] = (tactics[i.mitre.tactic] || 0) + 1; });
    const topTactics = Object.entries(tactics).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => k + ' (' + v + ')').join(', ');
    const posture = critOpen >= 3 ? 'CRITICAL' : critOpen >= 1 ? 'HIGH' : critHigh ? 'ELEVATED' : 'NORMAL';
    const th = topHost(all);
    const ranked = un.map((i) => ({ i, r: risk(i, all) })).sort((a, b) => b.r - a.r).slice(0, 3);

    const lines = [
      '📊 **' + tr('Situation summary', 'สรุปสถานการณ์') + '** — ' + tr('Posture', 'ระดับความเสี่ยงรวม') + ': **' + posture + '**',
      '- ' + tr('Total ', 'ทั้งหมด ') + all.length + tr(' incidents · unresolved ', ' เหตุการณ์ · ยังไม่แก้ไข ') + un.length +
        ' (Open ' + cnt('Open') + ', Investigating ' + cnt('Investigating') + ', Contained ' + cnt('Contained') + ')',
      '- ' + tr('Unresolved Critical/High: ', 'Critical/High ที่ยังไม่แก้ไข: ') + critHigh + ' (Critical ' + critOpen + ')',
      '- ' + tr('Top tactics: ', 'Tactic ที่พบมากสุด: ') + (topTactics || '—')
    ];
    if (th) lines.push('- ' + tr('Most affected host: ', 'เครื่องที่ถูกกระทบมากสุด: ') + '**' + th.host + '** (' + th.n + tr(' alerts', ' แจ้งเตือน') + ')');
    lines.push('', '🎯 **' + tr('Top priorities', 'เรื่องที่ต้องทำก่อน') + '**');
    ranked.forEach(({ i, r }, n) => lines.push((n + 1) + '. ' + i.id + ' · ' + r + '/100 · ' + i.title));
    if (th) lines.push('', '💡 ' + tr('Suggested next: ask "attack chain ' + th.host + '" to see how the intrusion progressed.',
      'แนะนำต่อ: พิมพ์ "attack chain ' + th.host + '" เพื่อดูลำดับการบุกรุก'));
    return lines.join('\n');
  }

  function priority(all, n) {
    const ranked = unresolved(all).map((i) => ({ i, r: risk(i, all) })).sort((a, b) => b.r - a.r).slice(0, n || 5);
    if (!ranked.length) return tr('No unresolved incidents. 🎉', 'ไม่มีเหตุการณ์ค้างอยู่ 🎉');
    const lines = ['🎯 **' + tr('Risk-ranked queue (top ' + ranked.length + ')', 'คิวเรียงตามความเสี่ยง (' + ranked.length + ' อันดับแรก)') + '**'];
    ranked.forEach(({ i, r }, k) => lines.push((k + 1) + '. ' + i.id + ' · **' + r + '** (' + riskLabel(r) + ') · ' + A.status(i) + ' · ' + i.asset.hostname + ' — ' + i.title));
    lines.push('', tr('Score = severity + status + rule level + related alerts. Ask "analyze INC-xxxx" for detail.',
      'คะแนน = ความรุนแรง + สถานะ + ระดับกฎ + แจ้งเตือนที่เกี่ยวข้อง พิมพ์ "วิเคราะห์ INC-xxxx" เพื่อดูรายละเอียด'));
    return lines.join('\n');
  }

  function analyze(id, all) {
    const inc = all.find((i) => i.id.toLowerCase() === id.toLowerCase());
    if (!inc) return tr('Incident ' + id + ' not found.', 'ไม่พบเหตุการณ์ ' + id);
    const r = risk(inc, all);
    const rel = related(inc, all);
    const next = A.playbookNext(inc, 3);
    const prog = A.playbookProgress(inc);
    const lines = [
      '🔍 **' + inc.id + '** — ' + inc.title,
      tr('Severity ', 'ความรุนแรง ') + inc.severity + ' · ' + tr('Status ', 'สถานะ ') + A.status(inc) + ' · ' + tr('Risk ', 'ความเสี่ยง ') + '**' + r + '/100** (' + riskLabel(r) + ')',
      'MITRE: ' + inc.mitre.tactic + ' / ' + inc.mitre.id + ' (' + inc.mitre.name + ')',
      tr('Asset ', 'เครื่อง ') + inc.asset.hostname + ' (' + inc.asset.ip + ') · ' + inc.src_ip + ' → ' + inc.dst_ip,
      '',
      '🧠 ' + insight(inc)
    ];
    if (rel.length) {
      lines.push('', '🔗 ' + tr('Related alerts (' + rel.length + '): ', 'แจ้งเตือนที่เกี่ยวข้อง (' + rel.length + '): ') + rel.slice(0, 6).map((o) => o.id).join(', '));
      lines.push(tr('Same host/IP appears in several alerts — likely one intrusion. Ask for the attack chain.', 'พบ host/IP เดียวกันในหลายแจ้งเตือน น่าจะเป็นการบุกรุกเดียวกัน ลองถาม attack chain'));
    }
    if (isPublicIp(inc.src_ip)) lines.push('🌐 ' + tr('Public source IP — check reputation on VirusTotal/AbuseIPDB (links in the drawer).', 'IP ต้นทางเป็น Public — ตรวจชื่อเสียงบน VirusTotal/AbuseIPDB (มีลิงก์ใน Drawer)'));
    lines.push('', '✅ ' + tr('Next playbook steps', 'ขั้นตอน Playbook ถัดไป') + ' (' + prog.done + '/' + prog.total + '):');
    if (next.length) next.forEach((s) => lines.push('- [' + s.phase + '] ' + s.text));
    else lines.push('- ' + tr('All playbook steps completed.', 'ทำครบทุกขั้นตอนแล้ว'));
    return lines.join('\n');
  }

  function chain(query, all) {
    const map = ipToHost(all);
    const q = query.toLowerCase();
    const ips = Object.keys(map).filter((ip) => map[ip].toLowerCase() === q || ip === q);
    const keys = new Set([q].concat(ips, ips.map((ip) => map[ip].toLowerCase())));
    if (map[query]) keys.add(map[query].toLowerCase());
    const hits = all.filter((i) => entities(i).some((e) => keys.has(e))).sort((a, b) => a._ts - b._ts);
    if (!hits.length) return tr('No alerts found for "' + query + '".', 'ไม่พบแจ้งเตือนของ "' + query + '"');

    const tactics = [];
    hits.forEach((i) => { if (tactics[tactics.length - 1] !== i.mitre.tactic) tactics.push(i.mitre.tactic); });
    const has = (t) => hits.some((i) => i.mitre.tactic === t);
    const lines = ['🧬 **' + tr('Attack chain', 'ลำดับการบุกรุก') + ': ' + query + '** (' + hits.length + tr(' alerts', ' แจ้งเตือน') + ')'];
    hits.forEach((i, n) => lines.push((n + 1) + '. ' + hhmm(i._ts) + ' · ' + i.id + ' · ' + i.mitre.tactic + ' · ' + i.mitre.id + ' — ' + i.title + ' [' + A.status(i) + ']'));
    lines.push('', '➡️ ' + tactics.join(' → '));
    const verdict = has('Impact') || has('Exfiltration')
      ? tr('Reached final-stage objectives (Impact/Exfiltration) → treat as an ACTIVE BREACH; escalate to incident commander.', 'ถึงเป้าหมายขั้นสุดท้าย (Impact/Exfiltration) → ถือเป็น ACTIVE BREACH ยกระดับถึงผู้บัญชาการเหตุการณ์')
      : has('Lateral Movement') || has('Command and Control')
        ? tr('Attacker has a foothold and is spreading → contain now before objectives are reached.', 'ผู้โจมตีมีฐานที่มั่นและกำลังแพร่กระจาย → ควบคุมทันทีก่อนถึงเป้าหมาย')
        : tr('Early-stage activity; monitor and block the source.', 'กิจกรรมระยะต้น เฝ้าระวังและบล็อกต้นทาง');
    lines.push('⚖️ ' + verdict);
    lines.push('💡 ' + tr('Recommended: isolate the host, reset credentials used on it, hunt the same IOCs fleet-wide.', 'แนะนำ: แยกเครื่อง รีเซ็ตรหัสผ่านที่ใช้บนเครื่อง และล่า IOC เดียวกันทั้งองค์กร'));
    return lines.join('\n');
  }

  function act(id, status, all) {
    const inc = all.find((i) => i.id.toLowerCase() === id.toLowerCase());
    if (!inc) return tr('Incident ' + id + ' not found.', 'ไม่พบเหตุการณ์ ' + id);
    const before = A.status(inc);
    if (before === status) return tr(inc.id + ' is already ' + status + '.', inc.id + ' อยู่ในสถานะ ' + status + ' อยู่แล้ว');
    A.setStatus(inc.id, status);
    return '⚙️ ' + tr('Done — ', 'ดำเนินการแล้ว — ') + inc.id + ': ' + before + ' → **' + status + '**. ' + tr('KPIs and charts updated.', 'อัปเดต KPI และกราฟแล้ว');
  }

  function help() {
    return [
      '🤖 **' + tr('What I can do', 'ฉันทำอะไรได้บ้าง') + '**',
      '- ' + tr('"summary" — situation overview & posture', '"สรุปสถานการณ์" — ภาพรวมและระดับความเสี่ยง'),
      '- ' + tr('"top priority" — risk-ranked queue', '"เรื่องเร่งด่วน" — คิวเรียงตามความเสี่ยง'),
      '- ' + tr('"analyze INC-1003" — deep dive + next steps', '"วิเคราะห์ INC-1003" — วิเคราะห์ละเอียด + ขั้นตอนถัดไป'),
      '- ' + tr('"attack chain hr-ws-033" — reconstruct the intrusion', '"attack chain hr-ws-033" — ไล่ลำดับการบุกรุก'),
      '- ' + tr('"contain INC-1003" / "resolve …" / "investigate …" — change status', '"ควบคุม INC-1003" / "แก้ไข …" / "สอบสวน …" — เปลี่ยนสถานะ'),
      '- ' + tr('"filter critical open" — filter the queue', '"กรอง critical open" — กรองตาราง')
    ].join('\n');
  }

  /* ---------------- intent router ---------------- */
  function respond(text) {
    const all = A.incidents();
    const low = text.toLowerCase().trim();
    const has = (...w) => w.some((x) => low.includes(x));
    const idm = text.match(/inc[-\s]?(\d{3,5})/i);

    if (idm) {
      const id = 'INC-' + idm[1];
      if (has('contain', 'ควบคุม')) return act(id, 'Contained', all);
      if (has('resolve', 'แก้ไข', 'ปิดเคส')) return act(id, 'Resolved', all);
      if (has('investigat', 'สอบสวน')) return act(id, 'Investigating', all);
      return analyze(id, all);
    }
    if (has('help', 'ทำอะไรได้', 'คำสั่ง')) return help();
    if (has('filter', 'กรอง')) {
      const sev = ['critical', 'high', 'medium', 'low'].find((s) => low.includes(s));
      const st = ['open', 'investigating', 'contained', 'resolved'].find((s) => low.includes(s));
      const cap = (s) => s && s[0].toUpperCase() + s.slice(1);
      A.filter({ severity: sev ? cap(sev) : 'all', status: st ? cap(st) : 'all' });
      return '🔎 ' + tr('Queue filtered: ', 'กรองคิวแล้ว: ') + (sev ? cap(sev) : tr('all severities', 'ทุกระดับ')) + ' / ' + (st ? cap(st) : tr('all statuses', 'ทุกสถานะ'));
    }

    // host / IP mentioned?
    const map = ipToHost(all);
    const hosts = Array.from(new Set(all.map((i) => i.asset.hostname)));
    const hostHit = hosts.find((h) => low.includes(h.toLowerCase())) || Object.keys(map).find((ip) => low.includes(ip));
    if (hostHit || has('chain', 'timeline', 'story', 'ห่วงโซ่', 'ลำดับการบุกรุก', 'เส้นเวลา')) {
      const target = hostHit || (topHost(all) || {}).host;
      return target ? chain(target, all) : tr('No host to analyse.', 'ไม่มีเครื่องให้วิเคราะห์');
    }
    if (has('priorit', 'top', 'urgent', 'เร่งด่วน', 'สำคัญ', 'ลำดับ')) return priority(all, 5);
    if (has('summar', 'overview', 'situation', 'สรุป', 'ภาพรวม', 'สถานการณ์')) return summary(all);
    return tr('I did not understand that. ', 'ฉันยังไม่เข้าใจคำสั่งนี้ ') + '\n\n' + help();
  }

  /* ---------------- UI ---------------- */
  function fmtMsg(text) {
    return esc(text).split('\n').map((line) => {
      let h = line.replace(/\*\*(.+?)\*\*/g, '<strong class="font-semibold text-white">$1</strong>')
        .replace(/\b(INC-\d{3,5})\b/g, '<button type="button" data-open-inc="$1" class="font-mono text-emerald-300 underline decoration-dotted hover:text-emerald-200">$1</button>');
      if (h.startsWith('- ')) h = '<span class="text-slate-500">•</span> ' + h.slice(2);
      return '<div class="' + (line ? '' : 'h-2') + '">' + h + '</div>';
    }).join('');
  }

  function build() {
    const root = document.createElement('div');
    root.id = 'agent-root';
    root.innerHTML =
      '<button id="agent-fab" type="button" class="fixed bottom-4 left-4 z-40 inline-flex items-center gap-2 rounded-full border border-emerald-500/40 bg-slate-900/95 px-4 py-2.5 text-sm font-semibold text-emerald-300 shadow-xl shadow-black/40 backdrop-blur transition hover:bg-emerald-500/15 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/50">' +
        '<svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="8" width="16" height="12" rx="3"/><path d="M12 8V4M9 13h.01M15 13h.01M9 17h6"/></svg>' +
        '<span>SOC AI Agent</span></button>' +
      '<section id="agent-panel" role="dialog" aria-label="SOC AI Agent" class="fixed bottom-4 right-4 z-50 hidden h-[min(720px,calc(100vh-2rem))] w-[calc(100vw-2rem)] max-w-md flex-col overflow-hidden rounded-2xl border border-slate-700 bg-slate-950 shadow-2xl shadow-black/60">' +
        '<header class="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-900 px-4 py-3">' +
          '<div><h2 class="flex items-center gap-2 text-sm font-semibold text-white"><span class="pulse-dot h-2 w-2 rounded-full bg-emerald-400"></span>SOC AI Agent</h2>' +
          '<p id="agent-sub" class="mt-0.5 text-[11px] text-slate-500"></p></div>' +
          '<button id="agent-close" type="button" aria-label="Close" class="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"><svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 6L6 18M6 6l12 12"/></svg></button>' +
        '</header>' +
        '<div id="agent-log" class="flex-1 space-y-3 overflow-y-auto p-4 text-[13px] leading-relaxed" aria-live="polite"></div>' +
        '<div id="agent-chips" class="flex flex-wrap gap-1.5 border-t border-slate-800 px-3 pt-2.5"></div>' +
        '<form id="agent-form" class="flex gap-2 p-3">' +
          '<input id="agent-input" type="text" autocomplete="off" maxlength="200" class="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 placeholder-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20" />' +
          '<button type="submit" class="rounded-lg bg-emerald-600 px-3.5 py-2 text-sm font-semibold text-white transition hover:bg-emerald-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"></button>' +
        '</form>' +
      '</section>';
    document.body.appendChild(root);
  }

  function labels() {
    $('#agent-sub').textContent = tr('Local · rule-based · no data leaves your browser', 'ทำงานในเครื่อง · rule-based · ไม่ส่งข้อมูลออกนอกเบราว์เซอร์');
    $('#agent-input').placeholder = tr('Ask: summary, analyze INC-1003…', 'ถาม: สรุปสถานการณ์, วิเคราะห์ INC-1003…');
    $('#agent-form button').textContent = tr('Send', 'ส่ง');
    const th = topHost(A.incidents());
    const chips = [
      [tr('Summary', 'สรุปสถานการณ์'), tr('summary', 'สรุปสถานการณ์')],
      [tr('Top priority', 'เรื่องเร่งด่วน'), tr('top priority', 'เรื่องเร่งด่วน')]
    ];
    if (th) chips.push([tr('Attack chain', 'Attack chain') + ' ' + th.host, 'attack chain ' + th.host]);
    chips.push([tr('Help', 'ช่วยเหลือ'), 'help']);
    $('#agent-chips').innerHTML = chips.map(([l, q]) =>
      '<button type="button" data-q="' + esc(q) + '" class="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-emerald-500/50 hover:text-emerald-300">' + esc(l) + '</button>').join('');
  }

  function addMsg(role, text) {
    const log = $('#agent-log');
    const el = document.createElement('div');
    el.className = role === 'user'
      ? 'ml-8 rounded-xl rounded-br-sm border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-emerald-100'
      : 'mr-4 rounded-xl rounded-bl-sm border border-slate-800 bg-slate-900 px-3 py-2.5 text-slate-300';
    el.innerHTML = role === 'user' ? esc(text) : fmtMsg(text);
    log.appendChild(el);
    if (role === 'user') log.scrollTop = log.scrollHeight;
    else log.scrollTop = Math.max(0, el.offsetTop - log.offsetTop - 8);
    return el;
  }

  function ask(text) {
    const q = text.trim();
    if (!q) return;
    openPanel();
    addMsg('user', q);
    const thinking = addMsg('agent', tr('Analyzing…', 'กำลังวิเคราะห์…'));
    thinking.classList.add('animate-pulse');
    setTimeout(() => {
      thinking.remove();
      let out;
      try { out = respond(q); } catch (e) { console.error(e); out = tr('Something went wrong while analysing.', 'เกิดข้อผิดพลาดระหว่างวิเคราะห์'); }
      addMsg('agent', out);
      labels();
    }, 350);
  }

  function openPanel() {
    const p = $('#agent-panel');
    if (!p.classList.contains('hidden')) return;
    p.classList.remove('hidden');
    p.classList.add('flex');
    $('#agent-fab').classList.add('hidden');
    if (!$('#agent-log').children.length) {
      addMsg('agent', tr('Hi, I am the SOC AI Agent. I analyse the incidents on this dashboard and can act on them. Try a quick action below.',
        'สวัสดี ฉันคือ SOC AI Agent ช่วยวิเคราะห์เหตุการณ์ในแดชบอร์ดและสั่งงานแทนได้ ลองกดปุ่มลัดด้านล่าง'));
    }
    labels();
  }

  function closePanel() {
    const p = $('#agent-panel');
    p.classList.add('hidden');
    p.classList.remove('flex');
    $('#agent-fab').classList.remove('hidden');
  }

  function init() {
    build();
    labels();
    $('#agent-fab').addEventListener('click', openPanel);
    $('#agent-close').addEventListener('click', closePanel);
    $('#agent-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const input = $('#agent-input');
      ask(input.value);
      input.value = '';
    });
    $('#agent-chips').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-q]');
      if (b) ask(b.dataset.q);
    });
    $('#agent-log').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-open-inc]');
      if (b) A.open(b.dataset.openInc);
    });
    document.querySelectorAll('.lang-btn').forEach((b) => b.addEventListener('click', () => setTimeout(labels, 0)));
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !$('#agent-panel').classList.contains('hidden') && !document.querySelector('#drawer-panel.translate-x-0')) closePanel();
    });

    // Deep-link helpers (used for documentation screenshots): ?agent=<prompt>&open=INC-1003
    const params = new URLSearchParams(window.location.search);
    if (params.get('open')) A.open(params.get('open'));
    if (params.get('agent')) ask(params.get('agent'));
  }

  A.whenReady(init);
})();
