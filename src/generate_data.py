"""
src/generate_data.py — synthetic multi-source access-log generator.

ALL DATA PRODUCED HERE IS SYNTHETIC. Names, IPs and events are simulated.

What it produces (in data/synthetic/):
    employees.csv     directory of employees (role, department, office, schedule)
    resources.csv     resource catalogue (type, sensitivity, owner, source system)
    access_logs.csv   ~120k+ events: logins, failed logins, file/DB/BI/API access,
                      downloads, uploads, access-denied — from SSO, VPN, file
                      shares, databases, BI, APIs and cloud storage
    ground_truth.csv  EVALUATION-ONLY labels for injected threat scenarios
                      (label=1) and benign-but-unusual events (label=0)

Realism built in:
    * per-role permission sets, schedules, volumes, download habits
    * per-employee activity level and schedule jitter
    * office / remote (VPN) / business-travel days, weekends, absences
    * occasional failed-password typos, DHCP address changes, quarter-end
      overtime and legitimate large downloads (benign false-positive pressure)

Usage:
    python -m src.generate_data                     # defaults from config.py
    python -m src.generate_data --employees 80 --days 120 --seed 7
"""
from __future__ import annotations

import argparse
import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

import config
from src.logging_setup import setup_logging

log = logging.getLogger(__name__)

FIRST_NAMES = ["Aarav", "Vivaan", "Aditya", "Arjun", "Sai", "Reyansh", "Krishna", "Ishaan",
               "Rohan", "Kabir", "Ananya", "Diya", "Saanvi", "Aadhya", "Kavya", "Meera",
               "Priya", "Riya", "Neha", "Pooja", "Rahul", "Vikram", "Karthik", "Suresh",
               "Lakshmi", "Divya", "Nikhil", "Tanvi", "Harsh", "Sneha", "Manoj", "Asha",
               "Farhan", "Zoya", "Joseph", "Maria", "Gurpreet", "Simran", "Tenzin", "Nisha"]
LAST_NAMES = ["Sharma", "Iyer", "Reddy", "Nair", "Patel", "Gupta", "Rao", "Menon", "Das",
              "Kulkarni", "Joshi", "Shetty", "Khan", "Singh", "Mehta", "Pillai", "Bose",
              "Verma", "Hegde", "Fernandes", "Chatterjee", "Agarwal", "Naidu", "Kapoor"]

ACCESS_EVENT_BY_TYPE = {"DATABASE": "DB_QUERY", "BI": "BI_VIEW", "API": "API_CALL",
                        "FILE_SHARE": "FILE_ACCESS", "REPOSITORY": "FILE_ACCESS",
                        "CLOUD_STORAGE": "FILE_ACCESS", "EXTERNAL": "FILE_ACCESS"}
MB = 1024 * 1024


@dataclass
class Employee:
    idx: int
    employee_id: str
    name: str
    role: str
    department: str
    office: str
    schedule: tuple[int, int]
    activity: float
    ws_ip: str
    vpn_ip: str
    hire_date: str
    profile: dict = field(repr=False, default_factory=dict)


class Generator:
    def __init__(self, n_employees: int, n_days: int, seed: int, start: str):
        self.rng = np.random.default_rng(seed)
        self.n_days = n_days
        self.start = date.fromisoformat(start)
        self.days = [self.start + timedelta(days=i) for i in range(n_days)]
        self.n_employees = n_employees
        self.rows: list[tuple] = []
        self.truth: list[dict] = []
        self.employees = self._build_employees()

    # ------------------------------------------------------------------ staff
    def _role_counts(self) -> dict[str, int]:
        base = {r: p["count"] for r, p in config.ROLE_PROFILES.items()}
        total = sum(base.values())
        if self.n_employees == total:
            return base
        scaled = {r: max(1, round(c * self.n_employees / total)) for r, c in base.items()}
        diff = self.n_employees - sum(scaled.values())
        order = sorted(scaled, key=lambda r: -scaled[r])
        i = 0
        while diff != 0:
            r = order[i % len(order)]
            if diff > 0:
                scaled[r] += 1; diff -= 1
            elif scaled[r] > 1:
                scaled[r] -= 1; diff += 1
            i += 1
        return scaled

    def _build_employees(self) -> list[Employee]:
        rng = self.rng
        offices = list(config.OFFICES)
        office_p = np.array([0.4, 0.2, 0.2, 0.2])
        used_names: set[str] = set()
        emps: list[Employee] = []
        idx = 0
        for role, n in self._role_counts().items():
            prof = config.ROLE_PROFILES[role]
            for _ in range(n):
                idx += 1
                while True:
                    name = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
                    if name not in used_names:
                        used_names.add(name)
                        break
                office = str(rng.choice(offices, p=office_p))
                subnet = config.OFFICES[office]["subnet"]
                s, e = prof["schedule"]
                shift = int(rng.choice([-1, 0, 0, 0, 1]))
                hire = self.start - timedelta(days=int(rng.integers(120, 3000)))
                emps.append(Employee(
                    idx=idx, employee_id=f"EMP{idx:03d}", name=name, role=role,
                    department=prof["department"], office=office, schedule=(s + shift, e + shift),
                    activity=float(np.clip(rng.lognormal(0, 0.2), 0.6, 1.6)),
                    ws_ip=f"{subnet}.{idx // 250 + 1}.{idx % 250 + 2}",
                    vpn_ip=f"172.16.{idx}.{int(rng.integers(2, 250))}",
                    hire_date=hire.isoformat(), profile=prof))
        return emps

    # ---------------------------------------------------------------- helpers
    def _ts(self, d: date, hour: float) -> datetime:
        hour = float(np.clip(hour, 0, 23.999))
        return datetime(d.year, d.month, d.day) + timedelta(seconds=int(hour * 3600))

    def _public_ip(self, foreign: bool = False) -> str:
        r = self.rng
        first = int(r.choice([185, 45, 91, 193])) if foreign else int(r.choice([103, 106, 117, 49]))
        return f"{first}.{r.integers(1, 255)}.{r.integers(1, 255)}.{r.integers(2, 255)}"

    def _emit(self, ts, emp: Employee, etype, resource, ip, loc, nbytes, status, session, source=None):
        if source is None:
            source = config.RESOURCES[resource][4] if resource else "SSO"
        self.rows.append((ts, emp.employee_id, etype, resource or "", source, ip, loc,
                          int(max(0, nbytes)), status, session))

    def _pick_resource(self, emp: Employee) -> str:
        res = list(emp.profile["resources"])
        w = np.array([emp.profile["resources"][r] for r in res], dtype=float)
        return str(self.rng.choice(res, p=w / w.sum()))

    def _resource_event(self, emp, d, hour, ip, loc, session, resource=None,
                        dl_scale=1.0, force=None):
        """One resource interaction: access, download or upload."""
        rng = self.rng
        resource = resource or self._pick_resource(emp)
        p_dl, dl_med, dl_sig = emp.profile["dl"]
        p_ul, ul_med, ul_sig = emp.profile["ul"]
        u = rng.random()
        kind = force or ("DOWNLOAD" if u < p_dl else "UPLOAD" if u < p_dl + p_ul else "ACCESS")
        rtype = config.RESOURCES[resource][1]
        if kind == "DOWNLOAD":
            nbytes = rng.lognormal(np.log(dl_med), dl_sig) * MB * dl_scale
            etype = "DOWNLOAD"
        elif kind == "UPLOAD":
            nbytes = rng.lognormal(np.log(ul_med), ul_sig) * MB
            etype = "UPLOAD"
        else:
            nbytes = rng.lognormal(np.log(40_000), 1.0)
            etype = ACCESS_EVENT_BY_TYPE[rtype]
        self._emit(self._ts(d, hour), emp, etype, resource, ip, loc, nbytes, "SUCCESS", session)

    def _session(self, emp, d, start_h, end_h, n_events, ip, loc, sid, login_source,
                 typo_prob=0.04, dl_scale=1.0):
        rng = self.rng
        if rng.random() < typo_prob:
            for k in range(int(rng.integers(1, 3))):
                self._emit(self._ts(d, start_h - 0.01 * (k + 1)), emp, "LOGIN_FAILED", None, ip, loc,
                           300, "FAILURE", sid, login_source)
        self._emit(self._ts(d, start_h), emp, "LOGIN", None, ip, loc, 800, "SUCCESS", sid, login_source)
        hours = np.sort(rng.uniform(start_h + 0.02, max(start_h + 0.05, end_h), size=n_events))
        for h in hours:
            self._resource_event(emp, d, h, ip, loc, sid, dl_scale=dl_scale)
        self._emit(self._ts(d, end_h + 0.01), emp, "LOGOUT", None, ip, loc, 200, "SUCCESS", sid, login_source)

    # ------------------------------------------------------------ normal day
    def _context(self, emp: Employee, d: date, weekend: bool):
        """Decide where the employee works from today: (ip, location, login_source, mode)."""
        rng = self.rng
        loc_home = emp.office
        if not weekend and rng.random() < emp.profile["travel"]:
            if rng.random() < 0.15:     # occasional legitimate overseas trip
                city = str(rng.choice(list(config.FOREIGN_LOCATIONS)))
            else:
                city = str(rng.choice(config.DOMESTIC_TRAVEL_CITIES))
            return self._public_ip(foreign=False), city, "VPN", "travel"
        if weekend or rng.random() < emp.profile["remote"]:
            return emp.vpn_ip, loc_home, "VPN", "remote"
        if rng.random() < config.BENIGN_ANOMALY_RATES["dhcp_new_ip"]:
            subnet = config.OFFICES[emp.office]["subnet"]
            return f"{subnet}.{rng.integers(100, 200)}.{rng.integers(2, 250)}", loc_home, "SSO", "dhcp"
        return emp.ws_ip, loc_home, "SSO", "office"

    def normal_day(self, emp: Employee, di: int, force_present=False, allow_benign=True):
        rng = self.rng
        d = self.days[di]
        weekend = d.weekday() >= 5
        if weekend and not force_present and rng.random() > config.WEEKEND_WORK_PROB:
            return None
        if not weekend and not force_present and rng.random() < config.ABSENCE_PROB:
            return None
        ip, loc, src, mode = self._context(emp, d, weekend)
        lo, hi = emp.profile["events"]
        n = max(4, int(rng.integers(lo, hi + 1) * emp.activity * (0.35 if weekend else 1.0)))
        s, e = emp.schedule
        start = s + rng.normal(0, 0.4)
        end = e + rng.normal(0, 0.5)
        benign = []
        # quarter-end overtime (Finance more likely in the last week of the month)
        ot_p = config.BENIGN_ANOMALY_RATES["overtime"] * (4 if emp.department == "Finance" and d.day >= 24 else 1)
        if allow_benign and not weekend and rng.random() < ot_p:
            end = e + rng.uniform(2.0, 4.0)
            n = int(n * 1.3)
            benign.append("benign_overtime")
        if mode in ("travel", "dhcp") and allow_benign:
            benign.append(f"benign_{mode}")
        sid = f"S{emp.idx:03d}{di:03d}"
        if rng.random() < 0.7 and not weekend:          # two sessions around lunch
            mid = (start + end) / 2
            n1 = n // 2
            self._session(emp, d, start, mid - 0.4, n1, ip, loc, sid + "a", src)
            self._session(emp, d, mid + 0.3, end, n - n1, ip, loc, sid + "b", src)
        else:
            self._session(emp, d, start, end, n, ip, loc, sid + "a", src)
        if allow_benign and emp.role in ("DevOps Engineer", "System Administrator", "Marketing Specialist") \
                and rng.random() < config.BENIGN_ANOMALY_RATES["big_legit_download"] * 3:
            res = self._pick_resource(emp)
            self._emit(self._ts(d, rng.uniform(start + 1, end - 1)), emp, "DOWNLOAD", res, ip, loc,
                       rng.uniform(250, 900) * MB, "SUCCESS", sid + "a")
            benign.append("benign_large_legit_download")
        for b in benign:
            self.truth.append(dict(employee_id=emp.employee_id, activity_date=d.isoformat(),
                                   label=0, scenario=b, description=_BENIGN_DESC[b]))
        return ip, loc, src

    # ------------------------------------------------------- threat scenarios
    def _out_of_role_resources(self, emp: Employee, sensitive_only=True) -> list[str]:
        own = set(emp.profile["resources"])
        return [r for r, meta in config.RESOURCES.items()
                if r not in own and meta[3] not in ("Shared", "External")
                and (not sensitive_only or meta[2] in config.SENSITIVE_LEVELS)]

    def _own_sensitive(self, emp: Employee) -> list[str]:
        own = [r for r in emp.profile["resources"] if config.RESOURCES[r][2] in config.SENSITIVE_LEVELS]
        return own or list(emp.profile["resources"])

    def scenario(self, name: str, emp: Employee, di: int, step: int, n_steps: int):
        rng = self.rng
        d = self.days[di]
        ctx = self.normal_day(emp, di, force_present=True, allow_benign=False)
        ip, loc, src = ctx
        sid = f"X{emp.idx:03d}{di:03d}"
        s, e = emp.schedule
        desc = ""
        if name == "malicious_exfiltration":
            scale = [0.5, 0.8, 1.0][min(step, 2)] if n_steps > 1 else 1.0
            targets = self._own_sensitive(emp) + self._out_of_role_resources(emp)[:1]
            ev_start = e + rng.uniform(0.5, 1.5)
            self._emit(self._ts(d, ev_start), emp, "LOGIN", None, emp.vpn_ip, emp.office, 800, "SUCCESS", sid, "VPN")
            total = rng.uniform(1500, 4500) * scale
            n_dl = int(rng.integers(20, 45))
            sizes = rng.dirichlet(np.ones(n_dl)) * total
            for k, mb in enumerate(sizes):
                h = ev_start + 0.05 + (k / n_dl) * rng.uniform(2.5, 4.0)
                self._emit(self._ts(d, h), emp, "DOWNLOAD", str(rng.choice(targets)), emp.vpn_ip, emp.office,
                           mb * MB, "SUCCESS", sid)
            up_total = total * rng.uniform(0.4, 0.8)
            for k in range(int(rng.integers(3, 8))):
                self._emit(self._ts(d, ev_start + 3.0 + 0.1 * k), emp, "UPLOAD", "ext_personal_cloud",
                           emp.vpn_ip, emp.office, up_total / 5 * MB, "SUCCESS", sid)
            desc = f"Insider staged and exfiltrated ~{total:,.0f} MB of sensitive data after hours, then uploaded to an unsanctioned external cloud."
        elif name == "compromised_account":
            city = str(rng.choice(list(config.FOREIGN_LOCATIONS)))
            aip = self._public_ip(foreign=True)
            h0 = rng.uniform(1.0, 3.0)
            nfail = int(rng.integers(4, 10))
            for k in range(nfail):
                self._emit(self._ts(d, h0 + 0.01 * k), emp, "LOGIN_FAILED", None, aip, city, 300, "FAILURE", sid, "VPN")
            self._emit(self._ts(d, h0 + 0.12), emp, "LOGIN", None, aip, city, 800, "SUCCESS", sid, "VPN")
            targets = self._own_sensitive(emp) + self._out_of_role_resources(emp)[:3]
            hours = np.sort(rng.uniform(h0 + 0.15, h0 + 1.6, size=int(rng.integers(20, 40))))
            for h in hours:
                r = str(rng.choice(targets))
                if r in emp.profile["resources"] or rng.random() < 0.6:
                    kind = "DOWNLOAD" if rng.random() < 0.35 else "ACCESS"
                    if kind == "DOWNLOAD":
                        self._emit(self._ts(d, h), emp, "DOWNLOAD", r, aip, city, rng.uniform(15, 60) * MB, "SUCCESS", sid)
                    else:
                        self._emit(self._ts(d, h), emp, ACCESS_EVENT_BY_TYPE[config.RESOURCES[r][1]], r, aip, city,
                                   rng.lognormal(np.log(40_000), 1.0), "SUCCESS", sid)
                else:
                    self._emit(self._ts(d, h), emp, "ACCESS_DENIED", r, aip, city, 0, "DENIED", sid)
            desc = f"Credentials used from {city} ({aip}) at night after {nfail} failed logins; sensitive data accessed and downloaded."
        elif name == "out_of_role_access":
            foreign = self._out_of_role_resources(emp)
            picks = list(rng.choice(foreign, size=min(len(foreign), int(rng.integers(3, 5))), replace=False))
            for k in range(int(rng.integers(10, 22))):
                r = str(rng.choice(picks))
                h = rng.uniform(s + 1, e - 1)
                if rng.random() < 0.2:
                    self._emit(self._ts(d, h), emp, "DOWNLOAD", r, ip, loc, rng.uniform(5, 40) * MB, "SUCCESS", sid)
                else:
                    self._emit(self._ts(d, h), emp, ACCESS_EVENT_BY_TYPE[config.RESOURCES[r][1]], r, ip, loc,
                               rng.lognormal(np.log(40_000), 1.0), "SUCCESS", sid)
            desc = f"Browsed resources owned by other departments: {', '.join(picks)}."
        elif name == "late_night_access":
            h0 = rng.uniform(0.5, 2.0)
            self._session(emp, d, h0, h0 + rng.uniform(1.5, 2.5), int(rng.integers(20, 40)),
                          emp.vpn_ip, emp.office, sid, "VPN", typo_prob=0.0, dl_scale=2.0)
            desc = "Extended activity session between midnight and 04:30 from VPN."
        elif name == "negligent_bulk_download":
            total = rng.uniform(800, 2000)
            n_dl = int(rng.integers(15, 35))
            for mb in rng.dirichlet(np.ones(n_dl)) * total:
                self._emit(self._ts(d, rng.uniform(s + 1, e - 1)), emp, "DOWNLOAD", self._pick_resource(emp),
                           ip, loc, mb * MB, "SUCCESS", sid)
            desc = f"Bulk-downloaded ~{total:,.0f} MB of own-department data during business hours (no external transfer)."
        elif name == "repeated_access_attempts":
            nfail = int(rng.integers(12, 30))
            for k in range(nfail):
                self._emit(self._ts(d, rng.uniform(s, e)), emp, "LOGIN_FAILED", None, ip, loc, 300, "FAILURE", sid, src)
            targets = self._out_of_role_resources(emp)
            for k in range(int(rng.integers(6, 15))):
                self._emit(self._ts(d, rng.uniform(s, e)), emp, "ACCESS_DENIED", str(rng.choice(targets)), ip, loc,
                           0, "DENIED", sid)
            desc = f"{nfail} failed logins and repeated denied access attempts to restricted resources."
        elif name == "first_time_resource":
            foreign = self._out_of_role_resources(emp)
            picks = list(rng.choice(foreign, size=int(rng.integers(1, 3)), replace=False))
            for k in range(int(rng.integers(2, 6))):
                r = str(rng.choice(picks))
                self._emit(self._ts(d, rng.uniform(s + 1, e - 1)), emp, ACCESS_EVENT_BY_TYPE[config.RESOURCES[r][1]],
                           r, ip, loc, rng.lognormal(np.log(40_000), 1.0), "SUCCESS", sid)
            desc = f"First-ever access to sensitive resource(s) outside role: {', '.join(picks)}."
        self.truth.append(dict(employee_id=emp.employee_id, activity_date=d.isoformat(), label=1,
                               scenario=name, description=desc))

    def _plan_scenarios(self) -> dict[tuple[str, int], tuple[str, int, int]]:
        """Pick (employee, start day) for every scenario instance. Returns {(emp_id, day): (name, step, n)}."""
        rng = self.rng
        plan: dict[tuple[str, int], tuple[str, int, int]] = {}
        used: set[str] = set()
        train_days = round(self.n_days * config.TRAIN_DAYS / config.N_DAYS)
        weekdays = [i for i, d in enumerate(self.days) if d.weekday() < 5]
        windows = [(max(config.WARMUP_DAYS * 3, 20), train_days - 1), (train_days + 2, self.n_days - 2)]
        for name, spec in config.THREAT_SCENARIOS.items():
            for window_idx, n_inst in enumerate(spec["instances"]):
                lo, hi = windows[window_idx]
                for _ in range(n_inst):
                    pool = [e for e in self.employees if e.employee_id not in used
                            and (spec["roles"] is None or e.role in spec["roles"])]
                    if not pool:
                        pool = [e for e in self.employees if e.employee_id not in used]
                    if not pool:  # small organisations: reuse employees (on non-overlapping days)
                        pool = list(self.employees)
                    emp = pool[int(rng.integers(len(pool)))]
                    used.add(emp.employee_id)
                    cand = [i for i in weekdays if lo <= i <= hi]
                    for _attempt in range(20):
                        start_pos = int(rng.integers(0, max(1, len(cand) - spec["days"])))
                        days = [cand[min(start_pos + s, len(cand) - 1)] for s in range(spec["days"])]
                        if not any((emp.employee_id, d) in plan for d in days):
                            break
                    for step, d in enumerate(days):
                        plan[(emp.employee_id, d)] = (name, step, spec["days"])
        return plan

    # ------------------------------------------------------------------ run
    def run(self) -> dict[str, pd.DataFrame]:
        plan = self._plan_scenarios()
        for emp in self.employees:
            for di in range(self.n_days):
                if (emp.employee_id, di) in plan:
                    name, step, n = plan[(emp.employee_id, di)]
                    self.scenario(name, emp, di, step, n)
                else:
                    self.normal_day(emp, di)
        cols = ["timestamp", "employee_id", "event_type", "resource_id", "source_system", "ip_address",
                "location", "bytes_transferred", "status", "session_id"]
        events = pd.DataFrame(self.rows, columns=cols).sort_values(["timestamp", "employee_id"], kind="stable")
        events.insert(0, "event_id", [f"EV{i:07d}" for i in range(1, len(events) + 1)])
        events["timestamp"] = events["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
        employees = pd.DataFrame([dict(employee_id=e.employee_id, name=e.name, department=e.department,
                                       role=e.role, office=e.office, country=config.HOME_COUNTRY,
                                       schedule_start=e.schedule[0], schedule_end=e.schedule[1],
                                       hire_date=e.hire_date, is_synthetic=1) for e in self.employees])
        resources = pd.DataFrame([dict(resource_id=r, name=m[0], resource_type=m[1], sensitivity=m[2],
                                       owner_department=m[3], source_system=m[4])
                                  for r, m in config.RESOURCES.items()])
        truth = pd.DataFrame(self.truth).drop_duplicates(["employee_id", "activity_date", "scenario"])
        split = self.days[round(self.n_days * config.TRAIN_DAYS / config.N_DAYS)].isoformat()
        truth["window"] = np.where(truth["activity_date"] < split, "training", "holdout")
        return dict(events=events, employees=employees, resources=resources, truth=truth)


_BENIGN_DESC = {
    "benign_overtime": "Legitimate overtime (quarter/month-end) — labelled normal.",
    "benign_travel": "Legitimate business travel from a new city — labelled normal.",
    "benign_dhcp": "Workstation received a new DHCP address — labelled normal.",
    "benign_large_legit_download": "Legitimate large download (release/backup/media) — labelled normal.",
}


def generate(n_employees=config.N_EMPLOYEES, n_days=config.N_DAYS, seed=config.SEED,
             start=config.START_DATE, out_dir: Path = config.SYNTHETIC_DIR) -> dict[str, pd.DataFrame]:
    gen = Generator(n_employees, n_days, seed, start)
    data = gen.run()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data["events"].to_csv(out_dir / "access_logs.csv", index=False)
    data["employees"].to_csv(out_dir / "employees.csv", index=False)
    data["resources"].to_csv(out_dir / "resources.csv", index=False)
    data["truth"].to_csv(out_dir / "ground_truth.csv", index=False)
    t = data["truth"]
    log.info("Generated %d events, %d employees, %d threat user-days, %d benign-unusual user-days -> %s",
             len(data["events"]), len(data["employees"]), int((t.label == 1).sum()),
             int((t.label == 0).sum()), out_dir)
    return data


def main(argv=None):
    setup_logging()
    p = argparse.ArgumentParser(description="Generate the SentinelLog synthetic dataset.")
    p.add_argument("--employees", type=int, default=config.N_EMPLOYEES)
    p.add_argument("--days", type=int, default=config.N_DAYS)
    p.add_argument("--seed", type=int, default=config.SEED)
    p.add_argument("--start", default=config.START_DATE)
    a = p.parse_args(argv)
    if not 10 <= a.employees <= 500:
        p.error("--employees must be between 10 and 500")
    if not 45 <= a.days <= 365:
        p.error("--days must be between 45 and 365")
    data = generate(a.employees, a.days, a.seed, a.start)
    t = data["truth"]
    print(f"[OK] {len(data['events']):,} synthetic events for {len(data['employees'])} employees "
          f"over {a.days} days")
    print(f"     threat scenarios (label=1): {int((t.label == 1).sum())} user-days "
          f"({t[t.label == 1].scenario.nunique()} scenario types)")
    print(f"     benign-unusual (label=0):   {int((t.label == 0).sum())} user-days")
    print(f"     written to {config.SYNTHETIC_DIR}")


if __name__ == "__main__":
    main()
