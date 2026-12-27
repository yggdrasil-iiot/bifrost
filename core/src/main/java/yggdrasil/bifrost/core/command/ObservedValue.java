package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * What the edge read from one node around a command: an OPC UA DataValue and when it was read.
 *
 * <p>On an intent entry this is the value before the command, on an outcome entry the value after it.
 * It says what was seen at {@code readAt}, not what the command overwrote: OPC UA has no conditional
 * Write, so another client can change the node between the read and the write.
 *
 * @param node            the node by namespace URI ({@code nsu=...}), as a mapping release names it; an index is the
 *                        server's to assign. The id the command carried when the server did not resolve it
 * @param value           the value as text, null when there was none
 * @param dataType        the OPC UA built-in type of the value, null when it has none
 * @param statusCode      the StatusCode of the read, null when the server gave no answer for this node
 * @param sourceTimestamp the DataValue's source timestamp, null when absent
 * @param serverTimestamp the DataValue's server timestamp, null when absent
 * @param readAt          when the edge received the answer, by the edge's clock
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ObservedValue(String node, String value, String dataType, Long statusCode,
                            String sourceTimestamp, String serverTimestamp, String readAt) {}
