package yggdrasil.bifrost.heimdall;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.sdk.core.types.DynamicStructType;
import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.UaException;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UShort;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;

/**
 * The structure OPC 40450-1 (Joining Systems Base) {@code SelectJoiningProcess} takes, encoded from the
 * definition the called server serves. Only the JoiningProcessId is set: the specification lets it
 * decide alone, so nothing else in the argument could select a different process.
 */
final class JoiningProcess {

    private static final String NAMESPACE_URI = "http://opcfoundation.org/UA/IJT/Base/";
    /** JoiningProcessIdentificationDataType in the published NodeSet (Opc.Ua.Ijt.Base.NodeIds.csv). */
    private static final int IDENTIFICATION = 3029;

    private JoiningProcess() {}

    static Variant identification(OpcUaClient client, String joiningProcessId) throws Exception {
        UShort index = client.getNamespaceTable().getIndex(NAMESPACE_URI);
        var type = index == null ? null
                : client.getDataTypeTree().getDataType(new NodeId(index, Unsigned.uint(IDENTIFICATION)));
        if (type == null) {
            throw new UaException(StatusCodes.Bad_DataTypeIdUnknown, "JoiningProcessIdentificationDataType not on server");
        }
        DynamicStructType s = DynamicStructType.newInstance(type);
        s.getMembers().put("JoiningProcessId", joiningProcessId);
        return new Variant(ExtensionObject.encode(client.getDynamicEncodingContext(), s));
    }
}
