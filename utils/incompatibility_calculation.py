from revapi_return_apis import get_incompatible_apis


def is_compatible_static(son, v2, c, son_this_version=None):
    """
    Check if two versions are compatible based on static compatibility rules.
    This is a placeholder function and should be replaced with actual logic.
    """
    # Placeholder logic for compatibility check
    # In a real scenario, this would involve checking version compatibility based on some criteria
    usage = son.get_temp_usage()
    if usage == set():
        return True
    ga = son.get_ga()
    if son_this_version is not None:
        v = son_this_version
    else:
        v = son.get_original_version()
    if son.get_ga() == v2:
        return True
    apis = get_incompatible_apis(ga+'|'+v, v2, c)
    # trim apis
    apis = set(api.split(':')[0] for api in apis)
    if apis.intersection(usage):
        return False
    return True