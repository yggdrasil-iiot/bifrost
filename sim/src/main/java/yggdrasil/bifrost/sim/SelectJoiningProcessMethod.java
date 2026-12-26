package yggdrasil.bifrost.sim;

import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import org.eclipse.milo.opcua.sdk.core.types.DynamicStructType;
import org.eclipse.milo.opcua.sdk.server.methods.AbstractMethodInvocationHandler;
import org.eclipse.milo.opcua.sdk.server.nodes.UaMethodNode;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.structured.Argument;

/**
 * {@code SelectJoiningProcess(productInstanceUri: String, joiningProcessIdentification:
 * JoiningProcessIdentificationDataType) -> (status: Int64, statusMessage: LocalizedText)} of OPC 40450-1
 * clause 7.7.7: which tightening program the tool runs. It selects and starts nothing.
 *
 * <p><b>A refused selection is a Good call.</b> The specification separates the two answers: the
 * StatusCode says the Method ran, {@code status} says what came of it (0 is success, clause 7.4). A
 * caller that looks at the StatusCode alone takes a refusal for a selection.
 *
 * <p>The tool knows its processes by JoiningProcessId. The specification falls back to the origin id
 * and then the selection name when that field is absent; no process here carries either, so such a
 * request finds nothing. The specification does not say what a missing identification is; it is
 * answered as invalid input.
 */
final class SelectJoiningProcessMethod extends AbstractMethodInvocationHandler {

    static final String NAME = "SelectJoiningProcess";

    /** Values of {@code status} (clause 7.4, table 55). */
    static final long OK = 0;
    static final long PRODUCT_INSTANCE_NOT_FOUND = 2;
    static final long IDENTIFIER_NOT_FOUND = 4;
    static final long INVALID_INPUT = 5;

    private final Argument[] inputs;
    private final Set<String> processes;
    private final Consumer<String> select;

    /**
     * @param processes the ids of the processes configured on this tool
     * @param select    applies the selection; called only with one of {@code processes}
     */
    SelectJoiningProcessMethod(UaMethodNode node, NodeId identification, Set<String> processes, Consumer<String> select) {
        super(node);
        this.inputs = new Argument[] {
            new Argument("productInstanceUri", NodeIds.String, -1, null,
                    LocalizedText.english("Empty: the tool this Method belongs to")),
            new Argument("joiningProcessIdentification", identification, -1, null,
                    LocalizedText.english("The joining process to select"))};
        this.processes = processes;
        this.select = select;
    }

    @Override
    public Argument[] getInputArguments() {
        return inputs;
    }

    @Override
    public Argument[] getOutputArguments() {
        return new Argument[] {
            new Argument("status", NodeIds.Int64, -1, null, LocalizedText.english("0 on success")),
            new Argument("statusMessage", NodeIds.LocalizedText, -1, null, LocalizedText.english("The status in words"))};
    }

    @Override
    protected Variant[] invoke(InvocationContext context, Variant[] inputValues) {
        String product = (String) inputValues[0].getValue();
        if (product != null && !product.isEmpty()) {
            return answer(PRODUCT_INSTANCE_NOT_FOUND, "this Method selects only for the tool it belongs to");
        }
        if (!(inputValues[1].getValue() instanceof DynamicStructType identification)) {
            return answer(INVALID_INPUT, "no joining process identification");
        }
        Map<String, Object> fields = identification.getMembers();
        if (fields.get(JoiningTypes.PROCESS_ID) instanceof String id) {
            if (!processes.contains(id)) {
                return answer(IDENTIFIER_NOT_FOUND, "no joining process with this id on this tool");
            }
            select.accept(id);
            return answer(OK, "selected");
        }
        return fields.get(JoiningTypes.ORIGIN_ID) == null && fields.get(JoiningTypes.SELECTION_NAME) == null
                ? answer(INVALID_INPUT, "the identification names no joining process")
                : answer(IDENTIFIER_NOT_FOUND, "no joining process with this identification on this tool");
    }

    private static Variant[] answer(long status, String message) {
        return new Variant[] {new Variant(status), new Variant(LocalizedText.english(message))};
    }
}
