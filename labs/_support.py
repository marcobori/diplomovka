"""Pure arithmetic impact reports; no network, subprocesses, or filesystem mutations."""
from math import isfinite

def impact_report(scenario, affected_units, unit_name, costs, *, evidence, assumptions):
    """Costs map component names to (quantity PER affected unit, EUR per quantity).
    Each affected unit is one independent synthetic case, not a forecast of incidents.
    """
    units = float(affected_units)
    if not isfinite(units) or units < 0 or units != int(units):
        raise ValueError("Affected units must be a nonnegative integer.")
    components = {}
    for name, (quantity, eur_per_quantity) in costs.items():
        quantity, eur_per_quantity = float(quantity), float(eur_per_quantity)
        if not all(isfinite(x) and x >= 0 for x in (quantity, eur_per_quantity)):
            raise ValueError("Cost assumptions must be finite and nonnegative.")
        components[name] = round(units * quantity * eur_per_quantity, 2)
    result = {
        "scenario":scenario, "simulation_only":True, "currency":"EUR",
        "affected_units":int(units), "unit":unit_name, "evidence":evidence,
        "assumptions":assumptions, "cost_basis_per_unit":costs,
        "components":components, "total_eur":round(sum(components.values()), 2),
        "interpretation":"Illustrative scenario only; not measured real-world loss or a forecast.",
    }
    print(result)
    return result
