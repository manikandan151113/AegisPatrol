import { useState } from "react";
import { api } from "../services/api";
import type { Insights as InsightsData } from "../types/api";
import { defang, formatTime } from "./format";
import { errorText } from "./OfficerField";
import { readOfficer } from "./officer";
import { StatusChip, humanize } from "./StatusChip";

/** Payment table, blacklist status, hosting details and linked sites for one check. */
export function Insights({ data, investigationId, onChanged }: { data: InsightsData; investigationId: string; onChanged: () => void }) {
  const [note, setNote] = useState<string | null>(null);
  const { payment, intelligence: intel, infrastructure: infra, related_sites: related } = data;

  async function monitor() {
    const officer = readOfficer();
    if (!officer) return setNote("Enter your officer ID in the form below first.");
    try {
      await api.startMonitoring(investigationId, officer, 24);
      setNote(null);
      onChanged();
    } catch (err) {
      setNote(errorText(err, "Monitoring wasn't started."));
    }
  }

  return (
    <>
      <section aria-labelledby="payment-title">
        <h3 id="payment-title">Payment details</h3>
        <Facts
          rows={[
            ["Payment modes", list(payment.payment_modes)],
            ["Payment gateway", list(payment.payment_gateway, "Not identified")],
            ["Gateway or link domain", list(payment.gateway_domains.map(defang))],
            ["Paid to", list(payment.payees)],
            ["Beneficiary name", payment.beneficiary_information],
            ["Anonymous payment", payment.anonymous_payment],
            ["Suspicious payment", payment.suspicious_payment],
            ["Illegal or unauthorised gateway", payment.unauthorised_gateway],
            ["Payment red flags", String(payment.red_flag_count)],
          ]}
        />
      </section>

      <section aria-labelledby="intel-title">
        <h3 id="intel-title">Past intelligence</h3>
        <p>
          <StatusChip value={intel.blacklist_status} /> <span className="hint">{intel.note}</span>
        </p>
        <ul className="notes">
          {intel.entries.map((e) => (
            <li key={`${e.source}-${e.list_type}`}>
              {humanize(e.list_type)} by {e.source}
              {e.reason && `: ${e.reason}`} (reliability {e.reliability.toLowerCase()}, listed {e.listed_at ?? "date not given"})
            </li>
          ))}
          {intel.other_complaints.length > 0 && <li>Named in other complaints: {intel.other_complaints.join(", ")}</li>}
          {intel.previous_actions.map((a) => (
            <li key={`${a.at}-${a.by}`}>
              Earlier action on {a.at.slice(0, 10)} by {a.by}
            </li>
          ))}
          {intel.related_blacklisted.length > 0 && (
            <li>Related blacklisted domains: {intel.related_blacklisted.map((e) => defang(e.domain)).join(", ")}</li>
          )}
        </ul>
      </section>

      <section aria-labelledby="infra-title">
        <div className="section-head">
          <h3 id="infra-title">Domain and hosting</h3>
          {data.monitored ? (
            <span className="chip chip-info">Being monitored</span>
          ) : (
            <button className="btn" onClick={monitor}>
              Monitor daily
            </button>
          )}
        </div>
        {note && <p className="notice notice-hold">{note}</p>}
        <Facts
          rows={[
            ["IP addresses", list(infra.ips)],
            ["Hosting provider", list(infra.hosting)],
            ["Network", list(infra.asn)],
            ["Nameservers", list(infra.nameservers)],
            ["Mail servers", list(infra.mail_servers)],
            ["Registrar", infra.registrar ?? "Not recorded"],
            ["Registered", infra.registered_at ? `${formatTime(infra.registered_at)} (${infra.domain_age_days} days ago)` : "Not recorded"],
            ["Registration expires", infra.expires_at ? formatTime(infra.expires_at) : "Not recorded"],
            ["Certificate expires", infra.certificate_expires ? formatTime(infra.certificate_expires) : "Not recorded"],
            ["Abuse contact", list(infra.abuse_contacts)],
          ]}
        />
        <h4>Linked sites</h4>
        {related.length === 0 ? (
          <p className="empty">No other checked site shares anything with this one.</p>
        ) : (
          <ul className="notes">
            {related.map((r) => (
              <li key={r.domain}>
                <code className="url">{defang(r.domain)}</code> ({r.strength} link:{" "}
                {[...new Set(r.links.map((l) => humanize(l.type).toLowerCase()))].join(", ")}){" "}
                {r.blacklist_status === "CONFIRMED_BLACKLISTED" && <StatusChip value={r.blacklist_status} />}
              </li>
            ))}
          </ul>
        )}
        <p className="hint">Sharing a host or nameserver is common and doesn't prove the same owner.</p>
      </section>
    </>
  );
}

function list(values: string[], none = "None found"): string {
  return values.length ? values.join(", ") : none;
}

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    <div className="table-wrap">
      <table>
        <tbody>
          {rows.map(([name, value]) => (
            <tr key={name}>
              <th scope="row">{name}</th>
              <td className="wrap-any">{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
