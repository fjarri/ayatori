//! Traversals of the type-erased graph, and the checks that can only be done on a complete graph.

use alloc::{collections::BTreeSet, format, vec, vec::Vec};

use super::{
    entities::{RuntimeError, SessionParameters},
    graph::{NodeRef, Side},
};

/// Which edges a traversal follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Edges {
    /// Arguments and dependencies: everything that has to be available before a node can be computed.
    All,
    /// Arguments only: everything a node's value is computed from.
    ArgsOnly,
}

fn children<SP: SessionParameters>(node: &NodeRef<SP>, edges: Edges) -> Vec<&NodeRef<SP>> {
    let inner = node.node();
    let mut result = inner.kind.args();
    if edges == Edges::All {
        result.extend(inner.dependencies.iter());
    }
    result
}

/// Returns all the nodes reachable from `root` (including `root` itself) in topological order:
/// every node comes after all of its arguments (and dependencies, for [`Edges::All`]).
///
/// Every node is listed once, even if it is reachable by several paths.
pub(crate) fn leaves_first<SP: SessionParameters>(root: &NodeRef<SP>, edges: Edges) -> Vec<NodeRef<SP>> {
    let mut result = Vec::new();
    let mut visited = BTreeSet::new();
    // An iterative post-order DFS (a recursive one could overflow the stack on long chains of nodes).
    // The flag is `true` if the node's children have already been pushed.
    let mut stack = vec![(root.clone(), false)];
    while let Some((node, expanded)) = stack.pop() {
        if expanded {
            result.push(node);
            continue;
        }
        if !visited.insert(node.id()) {
            continue;
        }
        stack.push((node.clone(), true));
        // Reversed so that the children are visited in the order they are listed.
        stack.extend(
            children(&node, edges)
                .into_iter()
                .rev()
                .filter(|child| !visited.contains(&child.id()))
                .map(|child| (child.clone(), false)),
        );
    }
    result
}

/// Returns all the nodes reachable from `root` (including `root` itself) in reverse topological order:
/// every node comes before all of its arguments (and dependencies, for [`Edges::All`]).
pub(crate) fn roots_first<SP: SessionParameters>(root: &NodeRef<SP>, edges: Edges) -> Vec<NodeRef<SP>> {
    let mut result = leaves_first(root, edges);
    result.reverse();
    result
}

/// Checks that the node can be computed at all: that it does not require both outputs of the same fork.
///
/// Such a node can be built (e.g. `f(l, r)` for `l | r = fork(...)`), but it will never be computed,
/// and neither will anything depending on it.
pub(crate) fn check_satisfiable<SP: SessionParameters>(node: &NodeRef<SP>) -> Result<(), RuntimeError> {
    let guard = &node.node().guard;
    let conflict = guard
        .iter()
        .find(|(fork, side)| *side == Side::Left && guard.contains(&(*fork, Side::Right)));
    if conflict.is_some() {
        return Err(RuntimeError::new(format!(
            "Node `{}` can never be computed: it requires both outputs of the same fork",
            node.node().name
        )));
    }
    Ok(())
}
