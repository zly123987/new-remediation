def create_nx_graph(main_method):
    if not main_method:
        print('Main class is empty. No path info could be provided')
        exit()
    G = nx.DiGraph()
    file_entrypoints = []
    file_entry_node = main_method
    file_entrypoints.append(file_entry_node)
    G.add_node(file_entry_node)
    # Return the root nodes' names
    return G, file_entrypoints

