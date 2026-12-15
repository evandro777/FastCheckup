//! The Security page: findings, the firewall check and the manual network scan. Kept apart from the window wiring in
//! `main.rs`; every function here fills `Main` and nothing else.
use fastcheckup_core::{admin::Admin, lan, security};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{Finding, LanHost, Main, SecTool, icon};

/// The Security page's buttons.
pub(crate) fn wire(ui: &Main) {
    let weak = ui.as_weak();
    ui.on_security_rescan(move || {
        let ui = weak.unwrap();
        // Back to user-level data, so the Overview offers the admin checks again.
        ui.set_admin_state(0);
        refresh_security(&ui, None);
    });
    let weak = ui.as_weak();
    ui.on_firewall_check(move || check_firewall(&weak.unwrap()));
    let weak = ui.as_weak();
    ui.on_lan_scan(move || lan_scan(&weak.unwrap()));
    let weak = ui.as_weak();
    ui.on_nmap_scan(move || nmap_scan(&weak.unwrap()));
    ui.set_nmap_available(lan::nmap_installed());
}

// pkexec blocks until the password dialog is answered, so it runs on a worker.
fn check_firewall(ui: &Main) {
    ui.set_fw_state(1);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = security::firewall_rules();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_fw_state(if r.is_ok() { 2 } else { 3 });
            ui.set_fw_text(r.unwrap_or_else(|e| e.to_string()).into());
        });
    });
}

// Both scans only start from their buttons. The built-in one takes a few seconds, so it runs on a worker.
fn lan_scan(ui: &Main) {
    run_lan_scan(ui, || Ok(lan::scan()));
}

// nmap fills the same table with more ports; its failure text goes to `nmap-error`.
fn nmap_scan(ui: &Main) {
    run_lan_scan(ui, lan::scan_nmap);
}

fn run_lan_scan(ui: &Main, scan: impl FnOnce() -> std::io::Result<Option<Vec<lan::Host>>> + Send + 'static) {
    ui.set_lan_state(1);
    ui.set_nmap_error("".into());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = scan();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let (state, hosts) = match r {
                Ok(Some(h)) => (2, h),
                Ok(None) => (3, Vec::new()),
                Err(e) => {
                    ui.set_nmap_error(e.to_string().into());
                    (4, Vec::new())
                }
            };
            ui.set_lan_state(state);
            let rows: Vec<LanHost> = hosts
                .into_iter()
                .map(|h| LanHost {
                    ip: h.ip.to_string().into(),
                    mac: h.mac.into(),
                    name: h.name.into(),
                    vendor: h.vendor.into(),
                    model: h.model.into(),
                    kind: h.kind,
                    shared: h.shared as i32,
                    ports: ports_text(&h.ports, false).into(),
                    risky_ports: ports_text(&h.ports, true).into(),
                    risky: h.ports.iter().any(|(p, _)| lan::risky(*p)),
                })
                .collect();
            ui.set_lan_risky(rows.iter().filter(|r| r.risky).count() as i32);
            ui.set_lan_hosts(ModelRc::new(VecModel::from(rows)));
        });
    });
}

/// "23 telnet, 445 smb": the risky ports (`risky` true) or the others, joined for one wrapping text.
fn ports_text(ports: &[(u16, String)], risky: bool) -> String {
    ports
        .iter()
        .filter(|(p, _)| lan::risky(*p) == risky)
        .map(lan::port_label)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Topic of a finding `code` (see `core::security::Finding`), as an index for `Tr.finding-group`:
/// 0 network, 1 programs running, 2 starts by itself, 3 accounts, 4 browser add-ons, 5 updates.
fn finding_group(code: i32) -> i32 {
    match code {
        0 | 1 | 10 | 15..=22 | 25..=30 => 0,
        2 | 3 => 1,
        4 | 5 | 7 => 2,
        6 | 9 | 23 | 24 => 3,
        11..=14 => 5,
        _ => 4,
    }
}

/// Sets the findings, worst first, and the per-level counts for the tiles.
pub(crate) fn set_findings(ui: &Main, mut findings: Vec<Finding>) {
    for f in &mut findings {
        f.group = finding_group(f.code);
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    let count = |level| findings.iter().filter(|f| f.level == level).count() as i32;
    ui.set_sec_suspicious(count(2));
    ui.set_sec_look(count(1));
    ui.set_sec_info(count(0));
    // The dashboard shows the worst three whatever their topic.
    ui.set_top_findings(ModelRc::new(VecModel::from(
        findings
            .iter()
            .filter(|f| f.level >= 0)
            .take(3)
            .cloned()
            .collect::<Vec<_>>(),
    )));
    // The page groups by topic: the topic with the worst finding first, worst first inside it. The sort is stable.
    let worst = |g: i32| findings.iter().filter(|f| f.group == g).map(|f| f.level).max();
    let order: Vec<_> = (0..6).map(|g| (std::cmp::Reverse(worst(g)), g)).collect();
    // Inside a topic, rows without an application come first (the firewall), then one run per application, the one
    // with the worst finding first. The sort is stable, so each run stays worst first.
    let app_worst = |f: &Finding| {
        findings
            .iter()
            .filter(|o| o.group == f.group && o.app == f.app)
            .map(|o| o.level)
            .max()
    };
    let mut keyed: Vec<_> = findings
        .iter()
        .map(|f| {
            let app = f.app.to_string();
            let key = (
                order[f.group as usize],
                !app.is_empty(),
                std::cmp::Reverse(app_worst(f)),
                app,
            );
            (key, f.clone())
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    findings = keyed.into_iter().map(|(_, f)| f).collect();
    let per_group: Vec<Vec<Finding>> = (0..6)
        .map(|g| findings.iter().filter(|f| f.group == g).cloned().collect())
        .collect();
    ui.set_fw_off(findings.iter().any(|f| f.code == 10));
    // Network always shows: it holds the firewall check.
    let mut ranked = order.clone();
    ranked.sort();
    let shown: Vec<i32> = ranked
        .iter()
        .map(|o| o.1)
        .filter(|&g| g == 0 || !per_group[g as usize].is_empty())
        .collect();
    ui.set_shown_groups(ModelRc::new(VecModel::from(shown)));
    // Level -1 is "checked, fine": listed on the page but not counted as a finding.
    ui.set_group_counts(ModelRc::new(VecModel::from(
        per_group
            .iter()
            .map(|v| v.iter().filter(|f| f.level >= 0).count() as i32)
            .collect::<Vec<_>>(),
    )));
    ui.set_group_findings(ModelRc::new(VecModel::from(
        per_group
            .into_iter()
            .map(|v| ModelRc::new(VecModel::from(v)))
            .collect::<Vec<_>>(),
    )));
    findings.retain(|f| f.level >= 0);
    ui.set_findings(ModelRc::new(VecModel::from(findings)));
}

pub(crate) fn refresh_security(ui: &Main, admin: Option<Admin>) {
    ui.set_security_busy(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let s = security::scan(admin.as_ref());
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let findings: Vec<Finding> = s
                .findings
                .into_iter()
                .map(|f| {
                    // The application a finding belongs to: the program of an open port (`extra`, `n` = pid) or of
                    // connections (`subject`), or the browser of an add-on (`n` indexes it). Rows sharing it are
                    // grouped under one header.
                    let (app, icon_name) = match f.code {
                        0 => (f.extra.as_str(), f.extra.as_str()),
                        1 => (f.subject.as_str(), f.subject.as_str()),
                        8 => security::BROWSERS.get(f.n as usize).map_or(("", ""), |b| (b.1, b.2)),
                        _ => ("", ""),
                    };
                    // A browser's connections (process `firefox`) and its add-ons share one group, named like the browser.
                    let (app, icon_name) = security::BROWSERS
                        .iter()
                        .find(|b| {
                            [b.1, b.2, b.2.trim_start_matches("google-")]
                                .iter()
                                // Firefox's process is `firefox-bin`.
                                .any(|k| k.eq_ignore_ascii_case(app.trim_end_matches("-bin")))
                        })
                        .map_or((app, icon_name), |b| (b.1, b.2));
                    Finding {
                        icon: icon(icon_name),
                        app: app.into(),
                        path: if f.code == 0 {
                            admin
                                .as_ref()
                                .and_then(|a| a.procs.iter().find(|p| p.0 == f.n).map(|p| p.1.clone()))
                                .unwrap_or_else(|| security::exe_of(f.n))
                                .into()
                        } else {
                            "".into()
                        },
                        code: f.code,
                        level: f.level,
                        subject: f.subject.clone().into(),
                        extra: f.extra.clone().into(),
                        n: f.n,
                        group: 0,
                    }
                })
                .collect();
            // Connections carry no pid: the header takes the path found for the same program's open ports.
            let paths: std::collections::HashMap<_, _> = findings
                .iter()
                .filter(|f| !f.path.is_empty())
                .map(|f| (f.app.clone(), f.path.clone()))
                .collect();
            let findings = findings
                .into_iter()
                .map(|mut f| {
                    if let Some(p) = paths.get(&f.app).filter(|_| f.code == 1) {
                        f.path = p.clone();
                    }
                    f
                })
                .collect();
            let tools: Vec<SecTool> = s
                .tools
                .iter()
                .map(|t| SecTool {
                    name: t.name.into(),
                    cmd: t.cmd.into(),
                    installed: t.installed,
                })
                .collect();
            set_findings(&ui, findings);
            ui.set_sec_tools(ModelRc::new(VecModel::from(tools)));
            ui.set_security_busy(false);
            ui.set_security_ago(0);
        });
    });
}
