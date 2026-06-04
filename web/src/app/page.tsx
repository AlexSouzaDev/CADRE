/**
 * Dashboard home — shows pending approvals and latest eval results.
 * Approval gate UI: human must approve/reject proposed actions here
 * before the executor processes them.
 */
export default function Home() {
  return (
    <main>
      <h1>Multi-Agent SIEM Dashboard</h1>
      <p>
        Pending response actions require human approval before execution.
        The approval gate is enforced server-side and cannot be bypassed.
      </p>
      <section>
        <h2>Pending Approvals</h2>
        <p>
          <em>
            Connect to the tRPC API (<code>/api/trpc/approvals.listPending</code>)
            to see pending actions.
          </em>
        </p>
      </section>
      <section>
        <h2>Evaluation Results</h2>
        <p>
          <em>
            Run <code>make reproduce</code> to generate results, then view them at
            <code>/api/trpc/incidents.evalSummary</code>.
          </em>
        </p>
      </section>
    </main>
  );
}
