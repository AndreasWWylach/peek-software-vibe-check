def allowed_orgs_for(ldap_user):
    org_membership_attr = "org_membership"
    # Attribute dictionaries are not database accessors.
    allowed = ldap_user.attrs.get(org_membership_attr, [])
    return allowed
