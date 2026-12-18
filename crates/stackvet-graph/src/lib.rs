use petgraph::algo::tarjan_scc;
use petgraph::graphmap::DiGraphMap;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct ImportGraph {
    edges: Vec<(String, String)>,
    edge_set: HashSet<(String, String)>,
    nodes: HashSet<String>,
}

impl ImportGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_node(&mut self, node: impl Into<String>) {
        self.nodes.insert(node.into());
    }

    pub fn add_import(&mut self, from: impl Into<String>, to: impl Into<String>) {
        let f = from.into();
        let t = to.into();
        self.nodes.insert(f.clone());
        self.nodes.insert(t.clone());
        if self.edge_set.insert((f.clone(), t.clone())) {
            self.edges.push((f, t));
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn incoming_count(&self, node: &str) -> usize {
        self.edges.iter().filter(|(_, to)| to == node).count()
    }

    pub fn outgoing_count(&self, node: &str) -> usize {
        self.edges.iter().filter(|(from, _)| from == node).count()
    }

    pub fn edges(&self) -> &[(String, String)] {
        &self.edges
    }

    pub fn has_edge(&self, from: &str, to: &str) -> bool {
        self.edge_set.contains(&(from.to_string(), to.to_string()))
    }

    /// Finds all circular dependencies using Tarjan's Strongly Connected Components algorithm
    pub fn find_cycles(&self) -> Vec<Vec<String>> {
        let mut graph = DiGraphMap::<&str, ()>::new();
        for (f, t) in &self.edges {
            graph.add_edge(f.as_str(), t.as_str(), ());
        }

        let sccs = tarjan_scc(&graph);
        let mut cycles = Vec::new();

        for component in sccs {
            if component.len() > 1 {
                // Multi-node cycle
                let mut cycle_nodes: Vec<String> =
                    component.into_iter().map(|s| s.to_string()).collect();
                // Ensure deterministic ordering
                cycle_nodes.sort();
                cycles.push(cycle_nodes);
            } else if component.len() == 1 {
                // Self-loop
                let node = component[0];
                if graph.contains_edge(node, node) {
                    cycles.push(vec![node.to_string()]);
                }
            }
        }

        cycles.sort_by(|a, b| a.first().cmp(&b.first()));
        cycles
    }

    /// Formats graph in Mermaid flowchart syntax with deterministic node IDs and escaped labels
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("flowchart TD\n");
        let mut sorted_nodes: Vec<&String> = self.nodes.iter().collect();
        sorted_nodes.sort();

        let mut id_map: HashMap<&str, String> = HashMap::new();
        for (counter, node) in sorted_nodes.into_iter().enumerate() {
            let id = format!("N{}", counter);
            id_map.insert(node.as_str(), id.clone());
            out.push_str(&format!("    {}[\"{}\"]\n", id, escape_mermaid_label(node)));
        }

        for (from, to) in &self.edges {
            if let (Some(f_id), Some(t_id)) = (id_map.get(from.as_str()), id_map.get(to.as_str())) {
                out.push_str(&format!("    {} --> {}\n", f_id, t_id));
            }
        }
        out
    }

    /// Formats graph in Graphviz DOT format with escaped labels
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph G {\n    rankdir=LR;\n");
        for (from, to) in &self.edges {
            out.push_str(&format!(
                "    \"{}\" -> \"{}\";\n",
                escape_dot_label(from),
                escape_dot_label(to)
            ));
        }
        out.push_str("}\n");
        out
    }

    /// Formats graph in clean ASCII representation
    pub fn to_ascii(&self) -> String {
        let mut out = String::new();
        let mut sorted_nodes: Vec<&String> = self.nodes.iter().collect();
        sorted_nodes.sort();

        for node in sorted_nodes {
            let targets: Vec<&str> = self
                .edges
                .iter()
                .filter(|(f, _)| f == node)
                .map(|(_, t)| t.as_str())
                .collect();
            if targets.is_empty() {
                out.push_str(&format!("* {}\n", node));
            } else {
                out.push_str(&format!("* {} -> {}\n", node, targets.join(", ")));
            }
        }
        out
    }
}

fn escape_mermaid_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "#quot;")
        .replace('\n', " ")
        .replace('\r', "")
}

fn escape_dot_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_cycles() {
        let mut graph = ImportGraph::new();
        // A -> B -> C -> A (cycle of 3)
        graph.add_import("a.py", "b.py");
        graph.add_import("b.py", "c.py");
        graph.add_import("c.py", "a.py");

        // D -> E (no cycle)
        graph.add_import("d.py", "e.py");

        let cycles = graph.find_cycles();
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].len(), 3);
        assert!(cycles[0].contains(&"a.py".to_string()));
        assert!(cycles[0].contains(&"b.py".to_string()));
        assert!(cycles[0].contains(&"c.py".to_string()));
    }

    #[test]
    fn test_self_loop() {
        let mut graph = ImportGraph::new();
        graph.add_import("loop.py", "loop.py");
        let cycles = graph.find_cycles();
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0], vec!["loop.py".to_string()]);
    }

    #[test]
    fn test_pr77_graph_keeps_direction_and_escapes_line_breaks() {
        let mut graph = ImportGraph::new();
        graph.add_node("z.py");
        graph.add_import("b\r\nname.py", "a.py");
        assert!(graph.has_edge("b\r\nname.py", "a.py"));
        assert!(!graph.has_edge("a.py", "b\r\nname.py"));
        graph.add_import("a.py", "b\r\nname.py");

        assert_eq!(
            graph.to_mermaid(),
            "flowchart TD\n    N0[\"a.py\"]\n    N1[\"b name.py\"]\n    N2[\"z.py\"]\n    N1 --> N0\n    N0 --> N1\n"
        );
        assert!(graph.to_dot().contains("\"a.py\" -> \"b\\r\\nname.py\";"));
    }

    #[test]
    fn test_edge_dedup_deterministic_mermaid_and_escaping() {
        let mut graph = ImportGraph::new();
        graph.add_import("b\"file.py", "a\\mod.py");
        graph.add_import("b\"file.py", "a\\mod.py");
        assert_eq!(graph.edge_count(), 1);

        let mermaid = graph.to_mermaid();
        assert_eq!(graph.to_mermaid(), mermaid);
        // Sorted node IDs: `a\mod.py` -> N0, `b"file.py` -> N1
        assert!(mermaid.contains("N0[\"a\\\\mod.py\"]"));
        assert!(mermaid.contains("N1[\"b#quot;file.py\"]"));
        assert!(mermaid.contains("N1 --> N0"));

        let dot = graph.to_dot();
        assert!(dot.contains("\"b\\\"file.py\" -> \"a\\\\mod.py\";"));
    }
}
