#!/usr/bin/env bash
# Patches sing-box dns/router.go with two mosdns-parity improvements:
#
#   1. Shared 5-second total deadline across the entire DNS exchange (matches
#      mosdns-rs ctx.deadline = now + 5s), only applied when the caller's ctx
#      has no deadline yet.
#
#   2. Multi-server race trigger from `race: true` + `action: "evaluate"` rules
#      inside sweepArmedDNSRules(). When the first domestic DNS responds with a
#      foreign IP while the other domestic DNS is still pending/dropped, ALL
#      matching `evaluate` rules launch concurrently (e.g. remote + remote2),
#      the slow domestic query is cancelled immediately (0ms wait), and the
#      first non-error remote response wins (cancelling the slower one).
#
# Usage: apply-dns-patch.sh <sing-box-dir>

set -euo pipefail

SB="${1:-sing-box}"
ROUTER="$SB/dns/router.go"
if [ ! -f "$ROUTER" ]; then
  echo "error: $ROUTER not found" >&2
  exit 2
fi

python3 - "$ROUTER" <<'PY'
import sys

path = sys.argv[1]
src = open(path, "r", encoding="utf-8").read()

def must(old, new, label):
    global src
    n = src.count(old)
    if n != 1:
        raise SystemExit(f"FAIL: anchor '{label}' expected 1 match, got {n}")
    src = src.replace(old, new, 1)
    print(f"OK   {label}")

# 1. Add defaultDNSExchangeTimeout constant (matches mosdns-rs 5s shared budget)
must(
    "type dnsPendingExchange struct {\n"
    "\ttransport adapter.DNSTransport\n"
    "\toptions   adapter.DNSQueryOptions\n"
    "\tfuture    *dnsEvaluatedFuture\n"
    "}\n",
    "const defaultDNSExchangeTimeout = 5 * time.Second\n\n"
    "type dnsPendingExchange struct {\n"
    "\ttransport adapter.DNSTransport\n"
    "\toptions   adapter.DNSQueryOptions\n"
    "\tfuture    *dnsEvaluatedFuture\n"
    "\trace      []dnsPendingExchange\n"
    "}\n",
    "dnsPendingExchange.race + defaultDNSExchangeTimeout",
)

# 2. Collect and trigger all ready RuleActionEvaluate rules in the same sweep pass
must(
    "\tmetadata := adapter.ContextFrom(ctx)\n"
    "\tfor index := 0; index < len(state.armedRules); {\n",
    "\tmetadata := adapter.ContextFrom(ctx)\n"
    "\tvar evalPending []dnsPendingExchange\n"
    "\tfor index := 0; index < len(state.armedRules); {\n",
    "sweepArmedDNSRules evalPending init",
)

must(
    "\t\tcase *R.RuleActionRespond:\n"
    "\t\t\tvar (\n"
    "\t\t\t\tresponse  *mDNS.Msg\n",
    "\t\tcase *R.RuleActionRespond:\n"
    "\t\t\tif len(evalPending) > 0 {\n"
    "\t\t\t\t// An earlier rule in this sweep already matched a foreign IP\n"
    "\t\t\t\t// and queued remote racing; do not let a later fallback respond\n"
    "\t\t\t\t// rule (e.g. empty NOERROR handler) override it.\n"
    "\t\t\t\tcontinue\n"
    "\t\t\t}\n"
    "\t\t\tvar (\n"
    "\t\t\t\tresponse  *mDNS.Msg\n",
    "sweepArmedDNSRules preserve evalPending over later respond",
)

must(
    "\t\tcase *R.RuleActionPredefined:\n"
    "\t\t\treturn exchangeWithRulesResult{\n"
    "\t\t\t\tresponse: action.Response(message),\n"
    "\t\t\t}, nil, true\n"
    "\t\t}\n"
    "\t}\n"
    "\treturn exchangeWithRulesResult{}, nil, false\n",
    "\t\tcase *R.RuleActionEvaluate:\n"
    "\t\t\ttransport, loaded := r.transport.Transport(action.Server)\n"
    "\t\t\tif !loaded {\n"
    "\t\t\t\tr.logger.ErrorContext(ctx, \"transport not found: \", action.Server)\n"
    "\t\t\t\tcontinue\n"
    "\t\t\t}\n"
    "\t\t\tqueryOptions := armed.options\n"
    "\t\t\tr.applyDNSRouteOptions(&queryOptions, action.RuleActionDNSRouteOptions)\n"
    "\t\t\tevalPending = append(evalPending, dnsPendingExchange{\n"
    "\t\t\t\ttransport: transport,\n"
    "\t\t\t\toptions:   queryOptions,\n"
    "\t\t\t})\n"
    "\t\tcase *R.RuleActionPredefined:\n"
    "\t\t\treturn exchangeWithRulesResult{\n"
    "\t\t\t\tresponse: action.Response(message),\n"
    "\t\t\t}, nil, true\n"
    "\t\t}\n"
    "\t}\n"
    "\tif len(evalPending) > 0 {\n"
    "\t\treturn exchangeWithRulesResult{}, &dnsPendingExchange{race: evalPending}, true\n"
    "\t}\n"
    "\treturn exchangeWithRulesResult{}, nil, false\n",
    "sweepArmedDNSRules handle RuleActionEvaluate",
)

# 3. Race all pending evaluate targets concurrently in finishPendingExchange
must(
    "\tif pending.future != nil {\n"
    "\t\tselect {\n"
    "\t\tcase <-pending.future.done:\n"
    "\t\tcase <-ctx.Done():\n"
    "\t\t\treturn exchangeWithRulesResult{err: ctx.Err()}\n"
    "\t\t}\n"
    "\t\treturn exchangeWithRulesResult{\n"
    "\t\t\tresponse:  pending.future.view(),\n"
    "\t\t\ttransport: pending.future.transport,\n"
    "\t\t\terr:       pending.future.err,\n"
    "\t\t}\n"
    "\t}\n"
    "\tresponse, err := r.client.Exchange(adapter.OverrideContext(ctx), pending.transport, message, r.finalizeExchangeOptions(pending.options), nil)\n",
    "\tif len(pending.race) > 0 {\n"
    "\t\tif len(pending.race) == 1 {\n"
    "\t\t\ttarget := pending.race[0]\n"
    "\t\t\tresponse, err := r.client.Exchange(adapter.OverrideContext(ctx), target.transport, message, r.finalizeExchangeOptions(target.options), nil)\n"
    "\t\t\treturn exchangeWithRulesResult{\n"
    "\t\t\t\tresponse:  response,\n"
    "\t\t\t\ttransport: target.transport,\n"
    "\t\t\t\terr:       err,\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\traceCtx, cancel := context.WithCancel(adapter.OverrideContext(ctx))\n"
    "\t\tdefer cancel()\n"
    "\t\tresultCh := make(chan exchangeWithRulesResult, len(pending.race))\n"
    "\t\tfor _, target := range pending.race {\n"
    "\t\t\ttarget := target\n"
    "\t\t\tmsgCopy := message.Copy()\n"
    "\t\t\tr.client.ExchangeAsync(raceCtx, target.transport, msgCopy, r.finalizeExchangeOptions(target.options), nil, func(response *mDNS.Msg, err error) {\n"
    "\t\t\t\tresultCh <- exchangeWithRulesResult{\n"
    "\t\t\t\t\tresponse:  response,\n"
    "\t\t\t\t\ttransport: target.transport,\n"
    "\t\t\t\t\terr:       err,\n"
    "\t\t\t\t}\n"
    "\t\t\t})\n"
    "\t\t}\n"
    "\t\tvar lastResult exchangeWithRulesResult\n"
    "\t\tfor i := 0; i < len(pending.race); i++ {\n"
    "\t\t\tselect {\n"
    "\t\t\tcase res := <-resultCh:\n"
    "\t\t\t\tif res.err == nil && res.response != nil {\n"
    "\t\t\t\t\tcancel()\n"
    "\t\t\t\t\treturn res\n"
    "\t\t\t\t}\n"
    "\t\t\t\tlastResult = res\n"
    "\t\t\tcase <-ctx.Done():\n"
    "\t\t\t\tcancel()\n"
    "\t\t\t\treturn exchangeWithRulesResult{err: ctx.Err()}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\tif lastResult.err == nil {\n"
    "\t\t\tlastResult.err = E.New(dnsRespondMissingResponseMessage)\n"
    "\t\t}\n"
    "\t\treturn lastResult\n"
    "\t}\n"
    "\tif pending.future != nil {\n"
    "\t\tselect {\n"
    "\t\tcase <-pending.future.done:\n"
    "\t\tcase <-ctx.Done():\n"
    "\t\t\treturn exchangeWithRulesResult{err: ctx.Err()}\n"
    "\t\t}\n"
    "\t\treturn exchangeWithRulesResult{\n"
    "\t\t\tresponse:  pending.future.view(),\n"
    "\t\t\ttransport: pending.future.transport,\n"
    "\t\t\terr:       pending.future.err,\n"
    "\t\t}\n"
    "\t}\n"
    "\tresponse, err := r.client.Exchange(adapter.OverrideContext(ctx), pending.transport, message, r.finalizeExchangeOptions(pending.options), nil)\n",
    "finishPendingExchange concurrent race",
)

# 4. Ensure exchangeWithRulesAsync routes pending.race through resumeExchangeWithRules
must(
    "\tif suspension.pending != nil && suspension.pending.future == nil {\n",
    "\tif suspension.pending != nil && suspension.pending.future == nil && len(suspension.pending.race) == 0 {\n",
    "exchangeWithRulesAsync skip single-shot fast path for race",
)

# 5. Shared 5s total deadline in Exchange() and ExchangeAsync()
must(
    "func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {\n"
    "\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)\n"
    "\tif exchangeCtx == nil {\n"
    "\t\treturn earlyResponse, err\n"
    "\t}\n"
    "\tctx = exchangeCtx.ctx\n",
    "func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {\n"
    "\tif _, hasDeadline := ctx.Deadline(); !hasDeadline {\n"
    "\t\tvar cancel context.CancelFunc\n"
    "\t\tctx, cancel = context.WithTimeout(ctx, defaultDNSExchangeTimeout)\n"
    "\t\tdefer cancel()\n"
    "\t}\n"
    "\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)\n"
    "\tif exchangeCtx == nil {\n"
    "\t\treturn earlyResponse, err\n"
    "\t}\n"
    "\tctx = exchangeCtx.ctx\n",
    "Exchange shared 5s deadline",
)

must(
    "func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {\n"
    "\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)\n"
    "\tif exchangeCtx == nil {\n"
    "\t\tcallback(earlyResponse, err)\n"
    "\t\treturn\n"
    "\t}\n"
    "\tctx = exchangeCtx.ctx\n",
    "func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {\n"
    "\tif _, hasDeadline := ctx.Deadline(); !hasDeadline {\n"
    "\t\tvar cancel context.CancelFunc\n"
    "\t\tctx, cancel = context.WithTimeout(ctx, defaultDNSExchangeTimeout)\n"
    "\t\torigCallback := callback\n"
    "\t\tcallback = func(response *mDNS.Msg, err error) {\n"
    "\t\t\tcancel()\n"
    "\t\t\torigCallback(response, err)\n"
    "\t\t}\n"
    "\t}\n"
    "\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)\n"
    "\tif exchangeCtx == nil {\n"
    "\t\tcallback(earlyResponse, err)\n"
    "\t\treturn\n"
    "\t}\n"
    "\tctx = exchangeCtx.ctx\n",
    "ExchangeAsync shared 5s deadline",
)

open(path, "w", encoding="utf-8").write(src)
print("dns/router.go patched cleanly")
PY

RULE_DNS="$SB/route/rule/rule_dns.go"
if [ ! -f "$RULE_DNS" ]; then
  echo "error: $RULE_DNS not found" >&2
  exit 2
fi

python3 - "$RULE_DNS" <<'PY'
import sys

path = sys.argv[1]
src = open(path, "r", encoding="utf-8").read()

old = (
    "\tif action.Race {\n"
    "\t\tswitch action.Action {\n"
    "\t\tcase \"\", C.RuleActionTypeRoute, C.RuleActionTypeRespond, C.RuleActionTypeReject, C.RuleActionTypePredefined:\n"
    "\t\tdefault:\n"
    "\t\t\treturn E.New(\"`race` requires a final action\")\n"
    "\t\t}\n"
    "\t\tif action.RouteOptions.Speculative {\n"
    "\t\t\treturn E.New(\"`race` and `speculative` cannot be combined on the same rule\")\n"
    "\t\t}\n"
    "\t}\n"
)
new = (
    "\tif action.Race {\n"
    "\t\tswitch action.Action {\n"
    "\t\tcase \"\", C.RuleActionTypeRoute, C.RuleActionTypeEvaluate, C.RuleActionTypeRespond, C.RuleActionTypeReject, C.RuleActionTypePredefined:\n"
    "\t\tdefault:\n"
    "\t\t\treturn E.New(\"`race` requires a final action\")\n"
    "\t\t}\n"
    "\t\tif action.RouteOptions.Speculative || action.EvaluateOptions.Speculative {\n"
    "\t\t\treturn E.New(\"`race` and `speculative` cannot be combined on the same rule\")\n"
    "\t\t}\n"
    "\t}\n"
)
if src.count(old) != 1:
    raise SystemExit(f"FAIL: anchor 'allow race on evaluate' expected 1 match, got {src.count(old)}")
open(path, "w", encoding="utf-8").write(src.replace(old, new, 1))
print("OK   route/rule/rule_dns.go allow race on evaluate")
PY
