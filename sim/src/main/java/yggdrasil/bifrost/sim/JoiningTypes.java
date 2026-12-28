package yggdrasil.bifrost.sim;

import java.util.List;

import org.eclipse.milo.opcua.sdk.core.Reference;
import org.eclipse.milo.opcua.sdk.core.typetree.DataTypeTree;
import org.eclipse.milo.opcua.sdk.core.types.codec.DynamicCodecFactory;
import org.eclipse.milo.opcua.sdk.server.ManagedNamespaceWithLifecycle;
import org.eclipse.milo.opcua.sdk.server.OpcUaServer;
import org.eclipse.milo.opcua.sdk.server.items.DataItem;
import org.eclipse.milo.opcua.sdk.server.items.MonitoredItem;
import org.eclipse.milo.opcua.sdk.server.nodes.UaDataTypeNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaNodeContext;
import org.eclipse.milo.opcua.sdk.server.nodes.UaObjectNode;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.eclipse.milo.opcua.stack.core.types.enumerated.StructureType;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureDefinition;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureField;

/**
 * The one DataType of OPC 40450-1 (Joining Systems Base) that {@code SelectJoiningProcess} takes,
 * under the specification's own namespace and the NodeIds its published NodeSet gives them
 * ({@code Opc.Ua.Ijt.Base.NodeIds.csv}: DataType 3029, Default Binary encoding 5121). A client reads
 * the definition from here and encodes the argument from it, as it would against a tool that
 * implements the specification.
 *
 * <p>This is a subset, not the information model: no ObjectType of the specification is served, so
 * nothing here claims conformance to one of its profiles.
 */
final class JoiningTypes extends ManagedNamespaceWithLifecycle implements JoiningResults.Home {

    static final String NAMESPACE_URI = "http://opcfoundation.org/UA/IJT/Base/";
    static final String IDENTIFICATION = "JoiningProcessIdentificationDataType";

    /** The structure's fields in encoding order; every one is optional (clause 10.21). */
    static final String PROCESS_ID = "JoiningProcessId";
    static final String ORIGIN_ID = "JoiningProcessOriginId";
    static final String SELECTION_NAME = "SelectionName";

    private static final int IDENTIFICATION_ID = 3029;
    private static final int IDENTIFICATION_BINARY_ID = 5121;

    JoiningTypes(OpcUaServer server) {
        super(server, NAMESPACE_URI);
        getLifecycleManager().addStartupTask(this::createNodes);
    }

    NodeId identification() {
        return newNodeId(IDENTIFICATION_ID);
    }

    @Override
    public QualifiedName name(String name) {
        return newQualifiedName(name);
    }

    @Override
    public NodeId id(int number) {
        return newNodeId(number);
    }

    @Override
    public void add(UaNode node) {
        getNodeManager().addNode(node);
    }

    @Override
    public UaNodeContext context() {
        return getNodeContext();
    }

    private void createNodes() {
        NodeId binary = newNodeId(IDENTIFICATION_BINARY_ID);
        UaDataTypeNode type = new UaDataTypeNode(getNodeContext(), identification(), newQualifiedName(IDENTIFICATION),
                LocalizedText.english(IDENTIFICATION), LocalizedText.NULL_VALUE, Unsigned.uint(0), Unsigned.uint(0), false);
        type.setDataTypeDefinition(new StructureDefinition(binary, NodeIds.Structure, StructureType.StructureWithOptionalFields,
                List.of(PROCESS_ID, ORIGIN_ID, SELECTION_NAME).stream()
                        .map(f -> new StructureField(f, LocalizedText.NULL_VALUE, NodeIds.TrimmedString, -1, null,
                                Unsigned.uint(0), true))
                        .toArray(StructureField[]::new)));
        type.addReference(new Reference(type.getNodeId(), NodeIds.HasSubtype, NodeIds.Structure.expanded(), false));
        getNodeManager().addNode(type);

        UaObjectNode encoding = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                .setNodeId(binary)
                .setBrowseName(new QualifiedName(0, "Default Binary"))
                .setDisplayName(LocalizedText.english("Default Binary"))
                .setTypeDefinition(NodeIds.DataTypeEncodingType)
                .buildAndAdd();
        type.addReference(new Reference(type.getNodeId(), NodeIds.HasEncoding, encoding.getNodeId().expanded(), true));
    }

    /**
     * Lets the server decode the structure; called once the nodes exist and before a client can connect.
     * Milo's Method argument check decodes with the static manager, so the codec is registered there.
     */
    void registerCodec() {
        DataTypeTree tree = getServer().getDataTypeTree();
        getServer().getStaticDataTypeManager().registerType(identification(),
                DynamicCodecFactory.create(tree.getDataType(identification()), tree), newNodeId(IDENTIFICATION_BINARY_ID), null, null);
    }

    @Override
    public void onDataItemsCreated(List<DataItem> items) { }

    @Override
    public void onDataItemsModified(List<DataItem> items) { }

    @Override
    public void onDataItemsDeleted(List<DataItem> items) { }

    @Override
    public void onMonitoringModeChanged(List<MonitoredItem> items) { }
}
