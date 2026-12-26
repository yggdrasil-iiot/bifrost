package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.node.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** A bundle is limited by what the proposal schema lists and by the 4 MiB release it would become, and validate says so. */
class MappingBundleSizeTest {
    static void grow(Path bundle,int from,int to,int words) throws Exception {
        ObjectNode p=(ObjectNode)read(bundle.resolve("proposal.json"));ObjectNode evidence=(ObjectNode)read(bundle.resolve("evidence/server-certificate-sim.json"));
        ArrayNode scope=evidence.putArray("scope");for(int w=0;w<words;w++)scope.add("machine-"+"x".repeat(80)+w);
        for(int i=from;i<to;i++){
            String id="copy-"+i,path="evidence/"+id+".json";byte[] b=bytes(evidence.put("id",id));Files.write(bundle.resolve(path),b);
            ((ArrayNode)p.path("files")).addObject().put("path",path).put("kind","evidence-artifact").put("id",id).put("version","1.0.0").put("sha256",sha(b));
        }
        Files.write(bundle.resolve("proposal.json"),bytes(p));ObjectNode s=(ObjectNode)read(bundle.resolve("submission.json"));String digest=sha(bundle.resolve("proposal.json"));
        Files.write(bundle.resolve("submission.json"),bytes(s.put("proposalSha256",digest).put("workspaceSha256",digest)));
    }
    @Test void moreThan4096FilesPassAndAReleaseThatCannotBePublishedIsRefused(@TempDir Path tmp) throws Exception {
        Path bundle=tmp.resolve("bundle");WorkOrderLinkBundle.create(bundle);
        grow(bundle,0,4200,1);
        assertEquals(List.of(),new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode"));
        grow(bundle,4200,4500,100);
        assertEquals(List.of("mapping.release-limit"),new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode"));
    }
}
