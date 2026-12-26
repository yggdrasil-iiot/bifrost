package yggdrasil.bifrost.core.acl;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

/** Value domain constraint. {@code type} is MetricDataType.toString() (e.g. "Double"). {@code min}/{@code max} are each optional; null means unbounded. Bounds are inclusive. A value that is not a finite number (NaN, ±Infinity) never satisfies a constraint, bounded or not. {@code allowed} is the closed list of a {@code String} value; only that type may carry it, and a String constraint without it admits nothing. */
public record Constraint(String type, Double min, Double max, @JsonInclude(JsonInclude.Include.NON_NULL) List<String> allowed) {
    public Constraint(String type, Double min, Double max) {this(type, min, max, null);}
}
