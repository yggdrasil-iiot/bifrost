package yggdrasil.bifrost.gates;

import com.fasterxml.jackson.databind.JsonNode;
import yggdrasil.bifrost.core.command.CommandLink;
import yggdrasil.bifrost.core.command.CommandProposal;
import yggdrasil.bifrost.core.command.WorkOrderCommand;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.persist.MemoryPersistence;
import org.eclipse.tahu.message.SparkplugBPayloadEncoder;
import org.eclipse.tahu.message.model.Metric.MetricBuilder;
import org.eclipse.tahu.message.model.MetricDataType;
import org.eclipse.tahu.message.model.PropertyDataType;
import org.eclipse.tahu.message.model.PropertySet.PropertySetBuilder;
import org.eclipse.tahu.message.model.PropertyValue;
import org.eclipse.tahu.message.model.SparkplugBPayload.SparkplugBPayloadBuilder;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** Gate over command proposals: verify, approve and propose-work-order are file/JSON only; publish delivers an envelope to the edge its
 *  statement names, as the one String metric of a Sparkplug B NCMD. Publish checks nothing - the edge does - so a gate
 *  can also deliver an envelope the edge must refuse. */
public final class CommandGate {
    private CommandGate(){}
    private static final List<String> PROPOSE_OPTIONS=List.of("--stream","--method","--process","--visit","--permit","--by","--by-key","--approved-by","--valid-for","--out");
    private static final String PROPOSE="command propose-work-order <registry> --stream <id> --method <nodeId> --process <joiningProcessId> --visit <id> --permit <file>|none --by <id> --by-key <path> --approved-by <id> --valid-for <seconds> --out <path>";
    static final String USAGE="usage: command verify <registry> <envelope> [--approved] | command approve <registry> <proposal> --approved-by <id> --approved-by-key <path> --policy <command-policy.json> --out <path> | command publish <envelope> --broker <url> | "+PROPOSE;
    /** Must match the edge's NcmdOpcUaBridge.METHOD_METRIC; gates does not depend on heimdall. */
    static final String METRIC="bifrost/command/v1";
    public static int run(String[] a){return run(a,Clock.systemUTC());}
    static int run(String[] a,Clock clock){
        try{
            require(a.length>=3,USAGE);
            JsonNode result;
            switch(a[0]){
                case "verify" -> {
                    require(a.length==3||a.length==4&&a[3].equals("--approved"),USAGE);
                    result=CommandProposal.verify(Path.of(a[1]),read(Path.of(a[2])),a.length==4,clock);
                }
                case "approve" -> {
                    require(a.length==11&&a[3].equals("--approved-by")&&a[5].equals("--approved-by-key")&&a[7].equals("--policy")&&a[9].equals("--out"),USAGE);
                    Path out=Path.of(a[10]);
                    require(!Files.exists(out),"command.out-exists");
                    var approval=CommandProposal.approve(Path.of(a[1]),read(Path.of(a[2])),a[4],Path.of(a[6]),Path.of(a[8]),clock);
                    if(out.toAbsolutePath().getParent()!=null)Files.createDirectories(out.toAbsolutePath().getParent());
                    Files.write(out,JSON.writeValueAsBytes(approval.envelope()),StandardOpenOption.CREATE_NEW);
                    result=approval.report().put("out",out.toString());
                }
                case "propose-work-order" -> {
                    Map<String,String> o=new HashMap<>();
                    for(int i=2;i+1<a.length;i+=2)o.put(a[i],a[i+1]);
                    require(a.length==2+2*PROPOSE_OPTIONS.size()&&o.keySet().equals(Set.copyOf(PROPOSE_OPTIONS))&&o.get("--valid-for").matches("[1-9][0-9]{0,4}"),USAGE);
                    Path out=Path.of(o.get("--out"));
                    require(!Files.exists(out),"command.out-exists");
                    byte[] permit=o.get("--permit").equals("none")?null:Files.readAllBytes(Path.of(o.get("--permit")));
                    var proposed=WorkOrderCommand.propose(Path.of(a[1]),o.get("--stream"),o.get("--method"),o.get("--process"),o.get("--visit"),permit,
                        o.get("--by"),Path.of(o.get("--by-key")),o.get("--approved-by"),Duration.ofSeconds(Long.parseLong(o.get("--valid-for"))),clock);
                    if(out.toAbsolutePath().getParent()!=null)Files.createDirectories(out.toAbsolutePath().getParent());
                    Files.write(out,JSON.writeValueAsBytes(proposed.envelope()),StandardOpenOption.CREATE_NEW);
                    var c=proposed.command();
                    result=object().put("kind","work-order-command-proposal").put("accepted",true).put("cmdId",c.cmdId()).put("device",c.target().device())
                        .put("joiningProcessId",c.joiningProcessId()).put("visitId",c.visitId()).put("permit",permit!=null).put("notAfter",c.notAfter().toString())
                        .put("out",out.toString()).put("execution","excluded");
                }
                case "publish" -> {
                    require(a.length==4&&a[2].equals("--broker"),USAGE);
                    result=publish(Files.readAllBytes(Path.of(a[1])),a[3]);
                }
                default -> throw new IllegalArgumentException(USAGE);
            }
            MappingGate.emit(result);return 0;
        }catch(Exception e){
            if(a.length>0&&a[0].equals("publish")&&!(e instanceof IllegalArgumentException))e.printStackTrace();
            try{
                var refusal=object().put("kind","command-refusal").put("accepted",false).put("error",String.valueOf(e.getMessage()));
                if(e instanceof CommandLink.Refusal l)refusal.put("detail",l.detail());
                MappingGate.emit(refusal.put("execution","excluded"));
            }catch(Exception ignored){}
            return e.getMessage()!=null&&e.getMessage().startsWith("usage")?2:1;
        }
    }

    /** One NCMD to spBv1.0/<group>/NCMD/<edge> of the statement's target: the envelope bytes as the String metric, property
     *  op=method, payload uuid = cmdId so the edge's RESULT answer correlates. */
    static JsonNode publish(byte[] envelope,String broker) throws Exception {
        // Read, not parsed: publish verifies nothing, so a statement the edge must refuse (a v1 one, say) is still delivered.
        JsonNode predicate=JSON.readTree(Base64.getDecoder().decode(text(JSON.readTree(envelope),"payload"))).path("predicate");
        String cmdId=text(predicate,"cmdId");
        String topic="spBv1.0/"+text(predicate.path("target"),"group")+"/NCMD/"+text(predicate.path("target"),"edge");
        var props=new PropertySetBuilder().addProperty("op",new PropertyValue(PropertyDataType.String,"method")).createPropertySet();
        var payload=new SparkplugBPayloadBuilder().setUuid(cmdId).setTimestamp(new Date())
            .addMetric(new MetricBuilder(METRIC,MetricDataType.String,new String(envelope,java.nio.charset.StandardCharsets.UTF_8)).properties(props).createMetric())
            .createPayload();
        MqttClient client=new MqttClient(broker,("gates-command-"+cmdId).substring(0,36),new MemoryPersistence());
        client.connect();
        try{client.publish(topic,new SparkplugBPayloadEncoder().getBytes(payload,false),1,false);}
        finally{client.disconnect();client.close();}
        return object().put("kind","command-publication").put("accepted",true).put("cmdId",cmdId).put("topic",topic).put("metric",METRIC);
    }
}
