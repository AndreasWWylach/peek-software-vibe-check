<?php
// Provider-side authoritative state retrieval: the handler re-fetches the
// authoritative payment from the provider API before mutating local state.
// Signature verification is NOT visible in this handler (it may happen in a
// job or middleware) — the rule retains the bounded observation.
function handleStripeWebhook(Request $request)
{
    $payload = $request->toArray();
    $payment = StripePayment::retrieve($payload["id"]);
    Payment::where("transaction_reference", $payload["id"])->update(["status" => "completed"]);
}
