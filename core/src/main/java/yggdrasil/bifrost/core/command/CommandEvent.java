package yggdrasil.bifrost.core.command;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * One recorded fact about a runtime command.
 *
 * <p>A command produces up to two of these. The <b>intent</b> is written before the applier touches
 * the plant, so that "no command reaches the plant without a record" is a claim the edge can keep;
 * the <b>outcome</b> is written after, because what actually happened is only knowable then. A
 * refusal that never reaches the applier produces one entry and no outcome.
 *
 * <p>Deliberately not an {@code ActivationEvent}. An activation records which model version became
 * live; this records who asked for what and what happened. Forcing one record to carry both is how
 * a ledger stops being readable.
 *
 * <p><b>{@code subject} is null unless {@code REQUIRE_SIGNED_COMMAND} is on</b>. The bar is on by
 * default; an edge that names it off keeps a record of what was decided, not of who asked.
 * {@code cmdId} and {@code value} are nullable for the same class of reason: both come off the
 * payload, and neither is required when the bar is off.
 *
 * <p><b>{@code observed} is what the edge read from the plant around the command</b>: on the intent
 * the values before it, on the outcome the values after it. {@code value} stays what was asked for.
 * Null on a refusal, which never reads the plant, and on every entry written before the field existed.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CommandEvent(String group, String edge, String cmdId, String subject,
                           String command, String value, String type,
                           String phase, String outcome, String reason, String at,
                           List<ObservedValue> observed) {

    /** An empty list says nothing a null does not, so there is one form of "nothing observed". */
    public CommandEvent {
        observed = observed == null || observed.isEmpty() ? null : List.copyOf(observed);
    }

    /** An entry with nothing observed. */
    public CommandEvent(String group, String edge, String cmdId, String subject, String command, String value,
                        String type, String phase, String outcome, String reason, String at) {
        this(group, edge, cmdId, subject, command, value, type, phase, outcome, reason, at, null);
    }

    /** {@code phase} values. */
    public static final String INTENT = "intent";
    public static final String OUTCOME = "outcome";
}
