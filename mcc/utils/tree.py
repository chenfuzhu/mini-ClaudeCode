from rich.tree import Tree


def build_file_tree(files: list[str], root_label: str = ".") -> Tree:
    tree = Tree(root_label)
    nodes: dict[str, Tree] = {"": tree}

    for file_path in files:
        parts = file_path.split("/")
        current_path = ""

        for index, part in enumerate(parts):
            parent_path = current_path
            current_path = "/".join(parts[: index + 1])

            if current_path in nodes:
                continue

            parent_node = nodes[parent_path]
            child_node = parent_node.add(part)
            nodes[current_path] = child_node

    return tree