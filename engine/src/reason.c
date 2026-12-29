#include "internal.h"

const char *action_name(unsigned a) {
    static const char *const names[] = {"", "allowed", "flagged", "escalated", "denied", "allowed_shadow"};
    return names[a];
}
static void explain(buf *b, const tg_policy *p, const tg_result *r) {
    static const char *const effects[] = {"", "allow", "flag", "escalate", "deny"};
    static const char *const labels[] = {"", "", "Flagged", "Escalated", "Denied"};
    if (r->blocked) {
        add(b, r->blocked);
        return;
    }
    if (r->decision == TG_ALLOW) {
        add(b, r->triggered ? "Action permitted; all triggered rules allow this action."
                            : "No rules triggered; action permitted.");
        return;
    }
    add(b, labels[r->decision]);
    if (r->mode == TG_SHADOW) add(b, " (shadow mode \xe2\x80\x94 action was allowed)");
    else if (r->action != r->decision) {
        add(b, " (enforced action: ");
        add(b, action_name(r->action));
        add(b, ")");
    }
    bool first = true;
    for (unsigned i = 0; i < r->count; i++) {
        const tg_rule_rec *x = &RULE(p, r->rule[i].rule);
        if (!r->rule[i].matched || x->effect == TG_ALLOW) continue;
        add(b, first ? " by: [" : "; [");
        first = false;
        put(b, txt(p, x->id));
        add(b, "] ");
        put(b, txt(p, x->name));
        add(b, " (effect: ");
        add(b, effects[x->effect]);
        add(b, ")");
    }
}
static size_t done(buf b) {
    if (b.cap) b.s[b.n < b.cap ? b.n : b.cap - 1] = 0;
    return b.n;
}
size_t tg_reason(const tg_policy *p, const tg_result *r, char *out, size_t cap) {
    buf b = {out, 0, cap};
    explain(&b, p, r);
    return done(b);
}
size_t tg_message(const tg_policy *p, const tg_result *r, char *out, size_t cap) {
    buf b = {out, 0, cap};
    if (r->action == TG_ASK || r->action == TG_DENY) {
        uint32_t i = r->applied_primary;
        if ((i == TG_NONE || !RULE(p, r->rule[i].rule).excerpt.len) && r->action == r->decision) i = r->primary;
        if (i != TG_NONE) put(&b, txt(p, RULE(p, r->rule[i].rule).excerpt));
        if (!b.n) explain(&b, p, r);
    }
    return done(b);
}
