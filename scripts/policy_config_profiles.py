"""Select compiler-proof requirements from consumed configuration fields."""


def required_profiles(policy, contract):
    if policy.get('schemaVersion') != 1:
        raise ValueError('Unknown config profile policy')
    values = contract['config']
    declarations = [(profile, False) for profile in
                    policy.get('profilesBySeries', {}).get(contract.get('kernelSeries'), [])]
    # A group describes one consumed configuration matrix. Requiring its full
    # field set avoids projecting a proof recipe onto unrelated header features.
    # Version, build ID and device identity do not select these requirements.
    for group in policy.get('configProfiles', []):
        required = group['requiresConsumed']
        if not required or len(set(required)) != len(required):
            raise ValueError('Invalid config profile requirements')
        entries = [(profile, False) for profile in group.get('equivalentConfigs', [])]
        entries += [(profile, True) for profile in group.get('payloadVariants', [])]
        if any(not profile or not set(profile) <= set(required) for profile, _ in entries):
            raise ValueError('Config profile overrides undeclared fields')
        if set(required) <= values.keys():
            declarations.extend(entries)
    result = []
    for profile, payload_variant in declarations:
        variant = {key: value for key, value in profile.items() if key in values and values[key] != value}
        requirement = (variant, payload_variant)
        if variant and requirement not in result:
            result.append(requirement)
    return result
