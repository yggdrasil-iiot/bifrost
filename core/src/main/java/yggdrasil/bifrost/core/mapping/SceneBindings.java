package yggdrasil.bifrost.core.mapping;
import com.fasterxml.jackson.databind.*;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
/** Independent 2.30 scene-binding validator: the approved table of which prim of one USD scene stands for which equipment.
 *  The document id is the scene id, one table per scene. Each row names a node of the hierarchy the table names, at or
 *  under scopeRoot; no prim path and no equipment appears twice; every equipment in that scope with a target instance has a
 *  row, so new equipment cannot be published with a stale table; and the cited evidence covers every row. Whether the scene
 *  has these prims is the scene checker's question: Bifrost reads no USD. */
final class SceneBindings {
 static final String KIND="scene-binding";
 static void validate(Collection<JsonNode> docs){
  Set<String> scenes=new HashSet<>();
  for(JsonNode table:docs){
   if(!text(table,"kind").equals(KIND))continue;
   require(scenes.add(text(table,"id")),"scene-binding.duplicate-scene");
   Map<String,String> parents=null;
   for(JsonNode d:docs)if(text(d,"kind").equals(EquipmentHierarchy.KIND)&&d.path("id").equals(table.at("/equipmentRef/id"))&&d.path("version").equals(table.at("/equipmentRef/version"))){
    parents=new HashMap<>();
    for(JsonNode n:d.path("nodes"))parents.put(text(n,"equipmentInstanceId"),n.path("parentEquipmentInstanceId").textValue());
   }
   String root=text(table,"scopeRoot");
   require(parents!=null&&parents.containsKey(root),"scene-binding.unresolved");
   Set<String> prims=new HashSet<>(),bound=new HashSet<>();
   for(JsonNode row:table.path("prims")){
    String equipment=text(row,"equipmentInstanceId");
    require(parents.containsKey(equipment),"scene-binding.unresolved");
    require(prims.add(text(row,"primPath")),"scene-binding.duplicate-prim");
    require(bound.add(equipment),"scene-binding.duplicate-equipment");
    require(within(parents,equipment,root),"scene-binding.outside-scope");
   }
   for(JsonNode d:docs)if(text(d,"kind").equals("target-instance")&&within(parents,text(d,"equipmentInstanceId"),root))
    require(bound.contains(text(d,"equipmentInstanceId")),"scene-binding.incomplete");
   Set<String> cited=new HashSet<>(),covered=new HashSet<>();
   for(JsonNode ref:table.path("evidenceRefs"))cited.add(text(ref,"artifactId"));
   for(JsonNode d:docs)if(text(d,"kind").equals("evidence-artifact")&&cited.contains(text(d,"id")))d.path("scope").forEach(e->covered.add(e.asText()));
   require(covered.containsAll(bound),"scene-binding.evidence-scope");
  }
 }
 /** The hierarchy validator has already refused cycles and missing parents. */
 private static boolean within(Map<String,String> parents,String equipment,String root){
  for(String e=equipment;e!=null;e=parents.get(e))if(e.equals(root))return true;
  return false;
 }
}
