package yggdrasil.bifrost.core.activation;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * The authorizable activation roles, serialized lowercase in the policy JSON.
 *
 * <p>{@code BREAK_GLASS_APPROVE} is the emergency approver role. A duty principal is granted it and
 * NOT {@code APPROVE}, which is what makes the emergency marking derived rather than claimed: the
 * one person holding a duty key cannot produce an unmarked activation, because no grant would
 * authorize one. A request flag could have been omitted; a missing grant cannot.
 */
public enum ActivationAction {
    ACTIVATE, APPROVE, BREAK_GLASS_APPROVE, PUBLISH,
    /** A command proposal (core.command.CommandProposal): the agent signs it, the approver co-signs it. Neither is
     *  implied by ACTIVATE or APPROVE. */
    PROPOSE_COMMAND, APPROVE_COMMAND,
    /** A work-order command (core.command.WorkOrderCommand): the execution system co-signs that the work permit is its
     *  own. The grant's kind is the issuer it may speak for. APPROVE_COMMAND does not imply it. */
    ATTEST_WORK_ORDER;

    @JsonValue public String json() { return name().toLowerCase(); }

    @JsonCreator public static ActivationAction from(String s) {
        if (s == null) throw new IllegalArgumentException("action must not be null");
        return ActivationAction.valueOf(s.trim().toUpperCase());
    }
}
