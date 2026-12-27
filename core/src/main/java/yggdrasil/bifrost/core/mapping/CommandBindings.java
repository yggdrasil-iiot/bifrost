package yggdrasil.bifrost.core.mapping;
import com.fasterxml.jackson.databind.*;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
/** Independent command-binding validator: the published link between one governed member's read binding and one OPC UA
 *  Method of the same equipment. Every reference resolves inside the bundle, the read binding and the mapping set it reads
 *  belong to the equipment the link names, its device is that equipment's hierarchy path, the Method takes exactly one Double input with a UCUM unit, and no two links share a
 *  device and methodNodeId. From 2.26.0 the link also names the OPC UA server it may call: each listed certificate is a
 *  server-certificate evidence artifact in the bundle whose DER yields the listed SHA-1 thumbprint and, as its one
 *  subjectAltName URI, the link's applicationUri.
 *  A 2.31.0 link is a Method call that needs a work order: OPC 40450-1 SelectJoiningProcess, called with an empty
 *  productInstanceUri and a JoiningProcessId alone. It names who issues the work order, how long a proposal may stay valid,
 *  and the three governed members of the same equipment that say which unit stands there, in which visit, and whether it
 *  still does. No other link of the release may name its Method, under any device: a second link would be a way to call it
 *  without the work order.
 *  A 2.32.0 link is a 2.31.0 link that also names what its Method changes: governed members of the same equipment, each one
 *  OPC UA node. The Method's own node says nothing about them, and the edge records them around the call. */
final class CommandBindings {
 static final String KIND="command-binding",EFFECTS_VERSION="2.32.0";
 static final Set<String> WORK_ORDER_VERSIONS=Set.of("2.31.0",EFFECTS_VERSION);
 interface Reader {byte[] read(String path) throws Exception;}
 static void validate(Collection<JsonNode> docs,Reader files) throws Exception {
  Set<String> keys=new HashSet<>(),ordered=new HashSet<>();List<String> methods=new ArrayList<>();Map<String,Set<String>> ucum=new HashMap<>();
  Map<String,JsonNode> by=new HashMap<>();for(JsonNode d:docs)by.putIfAbsent(key(text(d,"kind"),text(d,"id"),text(d,"version")),d);
  for(JsonNode c:docs){
   if(!text(c,"kind").equals(KIND))continue;
   methods.add(text(c.path("method"),"methodNodeId"));
   if(WORK_ORDER_VERSIONS.contains(text(c,"schemaVersion"))){
    workOrder(by,c);endpoint(by,c.path("endpointRef"),files);
    ordered.add(text(c.path("method"),"methodNodeId"));continue;
   }
   JsonNode eq=c.path("equipmentRef"),hierarchy=find(by,EquipmentHierarchy.KIND,eq),evidence=find(by,"evidence-artifact",c.path("readBindingRef"));
   require(hierarchy!=null&&evidence!=null&&text(evidence,"schemaVersion").equals("1.1.0"),"command-binding.unresolved");
   Map<String,JsonNode> nodes=new HashMap<>();for(JsonNode n:hierarchy.path("nodes"))nodes.put(text(n,"equipmentInstanceId"),n);
   require(nodes.containsKey(text(eq,"equipmentInstanceId")),"command-binding.unresolved");
   ReadBindingProfile b=ReadBindingProfile.parse(files.read(text(evidence.path("file"),"path")),"command-binding.unresolved");
   JsonNode set=by.get(key("mapping-set",b.mappingSetId(),b.mappingSetVersion()));
   require(set!=null,"command-binding.unresolved");
   boolean mapped=false;for(JsonNode m:set.path("mappings"))mapped|=text(m,"mappingId").equals(b.mappingId());
   require(mapped,"command-binding.unresolved");
   // the mapping set's equipment too: the precondition reads that mapping, so another equipment's set would gate this Method
   require(b.equipmentInstanceId().equals(text(eq,"equipmentInstanceId"))&&text(set,"equipmentInstanceId").equals(b.equipmentInstanceId())
    &&b.device().equals(path(nodes,text(eq,"equipmentInstanceId"))),"command-binding.device-path");
   JsonNode in=c.path("method").path("inputs");
   require(in.size()==1&&!text(in.get(0),"name").isEmpty()&&text(in.get(0),"type").equals("Double")&&ucum.computeIfAbsent(text(c,"schemaVersion"),CommandBindings::ucum).contains(text(in.get(0),"unit")),"command-binding.inputs");
   if(text(c,"schemaVersion").equals("2.26.0"))endpoint(by,c.path("endpointRef"),files);
   require(keys.add(b.device()+"\n"+text(c.path("method"),"methodNodeId")),"command-binding.duplicate");
  }
  for(String m:ordered)require(Collections.frequency(methods,m)==1,"command-binding.duplicate");
 }
 /** The equipment is a node of the hierarchy, and the visit is read from three different nodes of that equipment's own
  *  mapping set: strings for the unit and the visit, a Boolean for presence, each one OPC UA node read as it is, with a
  *  freshness bound. */
 private static void workOrder(Map<String,JsonNode> docs,JsonNode c){
  JsonNode eq=c.path("equipmentRef"),hierarchy=find(docs,EquipmentHierarchy.KIND,eq),visit=c.path("visit"),set=find(docs,"mapping-set",visit.path("mappingSetRef"));
  boolean known=false;if(hierarchy!=null)for(JsonNode n:hierarchy.path("nodes"))known|=text(n,"equipmentInstanceId").equals(text(eq,"equipmentInstanceId"));
  require(known&&set!=null,"command-binding.unresolved");
  require(text(set,"equipmentInstanceId").equals(text(eq,"equipmentInstanceId")),"command-binding.visit");
  Set<String> nodes=new HashSet<>();
  for(String[] f:new String[][]{{"unitMappingId","String"},{"visitMappingId","String"},{"presentMappingId","Boolean"}}){
   JsonNode mapping=null;for(JsonNode m:set.path("mappings"))if(text(m,"mappingId").equals(text(visit,f[0])))mapping=m;
   require(mapping!=null,"command-binding.unresolved");
   JsonNode source=text(mapping.path("valueRef"),"kind").equals("source")?find(docs,"source-definition",mapping.path("valueRef").path("sourceRef")):null;
   require(source!=null&&mapping.path("transform").isEmpty()&&mapping.path("temporalPolicy").path("maxAgeMs").asLong()>0
    &&text(source.path("access"),"kind").equals("opcua-node")&&text(source.path("access"),"identifierType").equals("string")
    &&text(source.path("rawRepresentation"),"mode").equals("typed")&&text(source.path("rawRepresentation"),"valueType").equals(f[1])
    &&nodes.add(text(source.path("access"),"namespaceUri")+"\n"+text(source.path("access"),"identifier")),"command-binding.visit");
  }
  if(text(c,"schemaVersion").equals(EFFECTS_VERSION))effects(docs,c.path("effects"),text(eq,"equipmentInstanceId"),nodes);
 }
 /** Every effect is a mapping of the equipment's own set: one OPC UA node, no node twice and none of the visit's nodes,
  *  which say whether the command may run and are not its to change. A transform is allowed: the edge records the node's own value. */
 private static void effects(Map<String,JsonNode> docs,JsonNode effects,String equipment,Set<String> taken){
  JsonNode set=find(docs,"mapping-set",effects.path("mappingSetRef"));
  require(set!=null,"command-binding.unresolved");
  require(text(set,"equipmentInstanceId").equals(equipment),"command-binding.effects");
  for(JsonNode id:effects.path("mappingIds")){
   JsonNode mapping=null;for(JsonNode m:set.path("mappings"))if(text(m,"mappingId").equals(id.asText()))mapping=m;
   require(mapping!=null,"command-binding.unresolved");
   JsonNode source=text(mapping.path("valueRef"),"kind").equals("source")?find(docs,"source-definition",mapping.path("valueRef").path("sourceRef")):null;
   require(source!=null&&mapping.path("temporalPolicy").path("maxAgeMs").asLong()>0
    &&text(source.path("access"),"kind").equals("opcua-node")&&text(source.path("access"),"identifierType").equals("string")
    &&taken.add(text(source.path("access"),"namespaceUri")+"\n"+text(source.path("access"),"identifier")),"command-binding.effects");
  }
 }
 /** Every listed certificate resolves to a server-certificate artifact whose DER yields the listed thumbprint and the
  *  link's applicationUri; no certificate is listed twice. */
 private static void endpoint(Map<String,JsonNode> docs,JsonNode ref,Reader files) throws Exception {
  Set<String> seen=new HashSet<>();
  for(JsonNode cert:ref.path("certificates")){
   JsonNode art=find(docs,"evidence-artifact",cert.path("certificateRef"));
   require(art!=null&&text(art,"schemaVersion").equals("1.1.0")&&text(art,"id").startsWith(ServerCertificates.ID_PREFIX)
    &&text(art.path("file"),"mediaType").equals(ServerCertificates.MEDIA_TYPE),"command-binding.endpoint");
   ServerCertificates.Parsed parsed;
   try{parsed=ServerCertificates.parse(files.read(text(art.path("file"),"path")));}
   catch(IllegalArgumentException e){throw new IllegalArgumentException("command-binding.endpoint");}
   require(parsed.thumbprintSha1().equals(text(cert,"thumbprintSha1"))&&parsed.applicationUri().equals(text(ref,"applicationUri"))
    &&seen.add(parsed.thumbprintSha1()),"command-binding.endpoint");
  }
 }
 private static String key(String kind,String id,String version){return kind+":"+id+"@"+version;}
 private static JsonNode find(Map<String,JsonNode> docs,String kind,JsonNode ref){return docs.get(key(kind,text(ref,"id"),text(ref,"version")));}
 /** Root first, joined with ':', as Muninn publishes it for the Sparkplug device id. The hierarchy validator has already
  *  refused cycles and missing parents. */
 private static String path(Map<String,JsonNode> nodes,String id){
  Deque<String> out=new ArrayDeque<>();
  for(JsonNode n=nodes.get(id);n!=null;n=n.path("parentEquipmentInstanceId").isNull()?null:nodes.get(text(n,"parentEquipmentInstanceId")))out.addFirst(text(n,"equipmentInstanceId"));
  return String.join(":",out);
 }
 /** The UCUM codes the link's contract version knows: the known-unit enum of that version's common schema. */
 private static Set<String> ucum(String version) {
  try(var in=CommandBindings.class.getResourceAsStream("/mapping-contracts/"+version+"/common.schema.json")){
   require(in!=null,"command-binding.inputs");
   Set<String> out=new HashSet<>();JSON.readTree(in).at("/$defs/unit/oneOf/0/properties/code/enum").forEach(x->out.add(x.asText()));
   require(!out.isEmpty(),"command-binding.inputs");return out;
  }catch(IllegalArgumentException e){throw e;}catch(Exception e){throw new IllegalArgumentException("command-binding.inputs");}
 }
}
