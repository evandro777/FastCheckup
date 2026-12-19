//! Docker: what `docker system df` says, and the stopped containers, unused images and volumes a review can remove,
//! grouped by compose project. Removals never use `-f`: Docker itself refuses what is in use.
use std::{collections::HashMap, io, process::Command};

use crate::apps::{command_ok, command_read, parse_size};

/// One row of `docker system df`; the strings are Docker's own (`1.2GB`).
#[derive(Clone, Debug, PartialEq)]
pub struct DockerRow {
    pub kind: String,
    pub size: String,
    pub reclaimable: String,
    pub reclaimable_bytes: u64,
}

/// Lines of `docker system df --format '{{json .}}'`.
fn parse_docker(text: &str) -> Vec<DockerRow> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            let field = |k: &str| v.get(k)?.as_str().map(String::from);
            let reclaimable = field("Reclaimable")?;
            // "1.2GB (50%)": the number is the first word.
            let bytes = parse_size(reclaimable.split_whitespace().next()?);
            Some(DockerRow {
                kind: field("Type")?,
                size: field("Size")?,
                reclaimable,
                reclaimable_bytes: bytes,
            })
        })
        .collect()
}

pub fn docker_usage() -> Vec<DockerRow> {
    command_read(Command::new("docker").args(["system", "df", "--format", "{{json .}}"]))
        .map_or(vec![], |t| parse_docker(&t))
}

/// One container, image or volume Docker can remove. `id` is the name shown, `path` what the `docker` command takes
/// (container or image ID, volume name), `note` Docker's own words about it (status, age).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DockerThing {
    pub id: String,
    pub path: String,
    pub size: u64,
    pub note: String,
    /// The Compose project it belongs to (`com.docker.compose.project`); empty when it has none.
    pub project: String,
    /// Images only: the full ID, which `docker image inspect` is matched by.
    pub key: String,
    /// `2026-12-10 14:29` for containers and images; empty for volumes.
    pub created: String,
    /// Images only: the Compose service that built it; empty when unknown.
    pub service: String,
    /// One of the newest builds of its service: a review starts with it unticked.
    pub keep: bool,
}

/// What `docker system df -v` lists that is safe to offer: stopped containers, images no container uses and volumes
/// no container uses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DockerDetail {
    pub containers: Vec<DockerThing>,
    pub images: Vec<DockerThing>,
    pub volumes: Vec<DockerThing>,
    /// Date (`2026-12-10`) the build cache was last used; empty when it is empty.
    pub cache_last_used: String,
    /// `(project, container name)` of the running containers of a project: what is listed for it is what is left over.
    pub running: Vec<(String, String)>,
}

/// Everything unused of one Compose project (`project` empty: things that belong to none).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DockerGroup {
    pub project: String,
    /// Names of its running containers; empty when none is.
    pub running: Vec<String>,
    pub containers: Vec<DockerThing>,
    pub images: Vec<DockerThing>,
    pub volumes: Vec<DockerThing>,
}

impl DockerGroup {
    /// What a review removes by default: containers and the older images. Volumes are listed apart because they
    /// hold data.
    pub fn size(&self) -> u64 {
        let ticked = self.containers.iter().chain(&self.images).filter(|t| !t.keep);
        ticked.map(|t| t.size).sum()
    }
}

/// The value of `key=` in Docker's `a=b,c=d` label text.
fn label<'a>(labels: &'a str, key: &str) -> &'a str {
    labels
        .split(',')
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("")
}

const PROJECT: &str = "com.docker.compose.project";

fn parse_docker_detail(text: &str) -> DockerDetail {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return DockerDetail::default();
    };
    let list = |k: &str| v.get(k).and_then(|l| l.as_array()).cloned().unwrap_or_default();
    let field = |x: &serde_json::Value, k: &str| x.get(k).and_then(|s| s.as_str()).unwrap_or("").to_string();
    let containers = list("Containers")
        .iter()
        .filter(|c| matches!(field(c, "State").as_str(), "exited" | "created" | "dead"))
        .map(|c| DockerThing {
            id: field(c, "Names"),
            // Names are unique and read better in the dialog than an ID; a container with two takes the first.
            path: field(c, "Names").split(',').next().unwrap_or_default().to_string(),
            size: parse_size(&field(c, "Size")),
            note: format!("{} · {}", field(c, "Image"), field(c, "Status")),
            project: label(&field(c, "Labels"), PROJECT).to_string(),
            created: field(c, "CreatedAt").chars().take(16).collect(),
            ..DockerThing::default()
        })
        .collect();
    let mut running: Vec<(String, String)> = list("Containers")
        .iter()
        .filter(|c| field(c, "State") == "running")
        .map(|c| (label(&field(c, "Labels"), PROJECT).to_string(), field(c, "Names")))
        .filter(|r| !r.0.is_empty())
        .collect();
    running.sort();
    let images: Vec<DockerThing> = list("Images")
        .iter()
        .filter(|i| field(i, "Containers") == "0")
        .map(|i| {
            let (repo, tag, id) = (field(i, "Repository"), field(i, "Tag"), field(i, "ID"));
            let untagged = repo == "<none>";
            let short = id.trim_start_matches("sha256:").chars().take(12).collect::<String>();
            let name = if untagged {
                format!("<none> ({short})")
            } else {
                format!("{repo}:{tag}")
            };
            DockerThing {
                // `repo:tag`, or the short ID when there is no tag to name it by.
                path: if untagged { short } else { name.clone() },
                key: id.clone(),
                id: name,
                size: parse_size(&field(i, "UniqueSize")),
                note: format!(
                    "{}, shares {} with other images",
                    field(i, "CreatedSince"),
                    field(i, "SharedSize")
                ),
                created: field(i, "CreatedAt").chars().take(16).collect(),
                ..DockerThing::default()
            }
        })
        .collect();
    let volumes = list("Volumes")
        .iter()
        .filter(|x| field(x, "Links") == "0")
        .map(|x| DockerThing {
            id: field(x, "Name"),
            path: field(x, "Name"),
            size: parse_size(&field(x, "Size")),
            note: String::new(),
            project: label(&field(x, "Labels"), PROJECT).to_string(),
            ..DockerThing::default()
        })
        .collect();
    // "2024-04-29 15:49:50 +0000 UTC" sorts as text.
    let cache_last_used = list("BuildCache")
        .iter()
        .map(|b| field(b, "LastUsedAt").chars().take(10).collect::<String>())
        .max()
        .unwrap_or_default();
    DockerDetail {
        containers,
        images,
        volumes,
        cache_last_used,
        running,
    }
}

/// Fills in the project (and the service, for an untagged image) of each image from `docker image inspect`, which
/// `df -v` does not carry. Anything missing leaves the image as it was.
fn apply_image_labels(images: &mut [DockerThing], inspect: &str) {
    let Ok(serde_json::Value::Array(all)) = serde_json::from_str::<serde_json::Value>(inspect) else {
        return;
    };
    for i in images.iter_mut() {
        let Some(labels) = all
            .iter()
            .find(|a| a.get("Id").and_then(|v| v.as_str()) == Some(i.key.as_str()))
            .and_then(|a| a.pointer("/Config/Labels"))
        else {
            continue;
        };
        let get = |k: &str| labels.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        i.project = get(PROJECT);
        i.service = get("com.docker.compose.service");
        // Only an untagged image needs the service to be told apart; `path` (the short ID) stays what removes it.
        if i.id.starts_with("<none>") && !i.service.is_empty() {
            i.id = format!("{} ({})", i.service, i.path);
        }
    }
}

/// Newest builds of each service that a review leaves unticked.
const KEEP_BUILDS: usize = 3;

/// Images newest first with the latest of each service marked `keep`, and the date added to the names shown. An image
/// with no service counts with the others of its repository. `path`, which `docker` gets, is left alone.
fn date_and_keep(d: &mut DockerDetail) {
    d.images.sort_by(|a, b| b.created.cmp(&a.created));
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for i in &mut d.images {
        let build = if i.service.is_empty() {
            i.path.rsplit_once(':').map_or("", |p| p.0).to_string()
        } else {
            i.service.clone()
        };
        let n = seen.entry((i.project.clone(), build)).or_default();
        *n += 1;
        i.keep = *n <= KEEP_BUILDS;
    }
    for t in d.containers.iter_mut().chain(&mut d.images) {
        if !t.created.is_empty() {
            t.id = format!("{}, {}", t.id, t.created);
        }
    }
}

fn group_at(groups: &mut Vec<DockerGroup>, d: &DockerDetail, project: &str) -> usize {
    groups.iter().position(|g| g.project == project).unwrap_or_else(|| {
        groups.push(DockerGroup {
            project: project.to_string(),
            running: d
                .running
                .iter()
                .filter(|r| r.0 == project)
                .map(|r| r.1.clone())
                .collect(),
            ..DockerGroup::default()
        });
        groups.len() - 1
    })
}

/// One group per project (and one for what belongs to none), the biggest first.
pub fn docker_groups(d: &DockerDetail) -> Vec<DockerGroup> {
    let mut groups: Vec<DockerGroup> = Vec::new();
    for t in &d.containers {
        let i = group_at(&mut groups, d, &t.project);
        groups[i].containers.push(t.clone());
    }
    for t in &d.images {
        let i = group_at(&mut groups, d, &t.project);
        groups[i].images.push(t.clone());
    }
    for t in &d.volumes {
        let i = group_at(&mut groups, d, &t.project);
        groups[i].volumes.push(t.clone());
    }
    groups.sort_by(|a, b| b.size().cmp(&a.size()).then(a.project.cmp(&b.project)));
    groups
}

/// Empty when Docker is missing, not allowed or too slow (`command_read` stops it after 30 s).
pub fn docker_detail() -> DockerDetail {
    let mut d = command_read(Command::new("docker").args(["system", "df", "-v", "--format", "json"]))
        .map_or_else(|_| DockerDetail::default(), |t| parse_docker_detail(&t));
    if !d.images.is_empty() {
        // One call for all of them; a failure only costs the project names.
        let keys: Vec<&str> = d
            .images
            .iter()
            .map(|i| i.key.as_str())
            .filter(|k| docker_id_ok(k))
            .collect();
        if let Ok(text) = command_read(Command::new("docker").args(["image", "inspect"]).args(&keys)) {
            apply_image_labels(&mut d.images, &text);
        }
    }
    date_and_keep(&mut d);
    d
}

/// `ActiveEnterTimestamp=Thu 2026-12-10 11:34:55 -03` to `2026-12-10 11:34`; empty for anything else.
fn parse_since(text: &str) -> String {
    let mut words = text
        .trim()
        .trim_start_matches("ActiveEnterTimestamp=")
        .split_whitespace();
    let is_date = |w: &str| w.len() == 10 && w.as_bytes()[4] == b'-' && w.as_bytes()[7] == b'-';
    let Some(date) = words.find(|w| is_date(w)) else {
        return String::new();
    };
    words.next().map_or(String::new(), |t| {
        format!("{date} {}", t.chars().take(5).collect::<String>())
    })
}

pub fn docker_since() -> String {
    command_read(Command::new("systemctl").args(["show", "docker", "-p", "ActiveEnterTimestamp"]))
        .map_or_else(|_| String::new(), |t| parse_since(&t))
}

/// Ids Docker hands out and names it accepts; the first character cannot be `-`, so it is never read as a flag.
fn docker_id_ok(id: &str) -> bool {
    id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || "_.:/@-".contains(c))
}

/// Removes one container (`rm`), image (`rmi`) or volume (`volume rm`). No `-f`: Docker itself refuses a running
/// container, an image a container still uses and a volume in use, which is the re-check before the write.
pub fn docker_remove(kind: &str, id: &str) -> io::Result<()> {
    if !docker_id_ok(id) {
        return Err(io::Error::other("bad Docker id"));
    }
    let args: &[&str] = match kind {
        "container" => &["rm"],
        "image" => &["rmi"],
        "volume" => &["volume", "rm"],
        _ => return Err(io::Error::other("unknown Docker kind")),
    };
    command_ok(Command::new("docker").args(args).arg(id)).map(drop)
}

pub fn docker_prune_cache() -> io::Result<()> {
    command_ok(Command::new("docker").args(["builder", "prune", "-f"])).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_df_is_parsed() {
        let text = concat!(
            r#"{"Active":"2","Reclaimable":"1.2GB (50%)","Size":"2.4GB","TotalCount":"5","Type":"Images"}"#,
            "\n",
            r#"{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Build Cache"}"#,
            "\nnot json\n"
        );
        let rows = parse_docker(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0].kind.as_str(), rows[0].reclaimable_bytes),
            ("Images", 1_200_000_000)
        );
        assert_eq!(rows[1].reclaimable_bytes, 0);
    }

    #[test]
    fn docker_detail_keeps_only_what_can_go() {
        let text = r#"{"Containers":[
            {"ID":"aa","Names":"web","Image":"nginx","State":"running","Status":"Up 5 days","Size":"2B"},
            {"ID":"bb","Names":"old","Image":"php","State":"exited","Status":"Exited (0) 3 weeks ago","Size":"264MB"}],
          "Images":[
            {"ID":"sha256:1111111111111111","Repository":"nginx","Tag":"latest","Containers":"0","UniqueSize":"50MB","SharedSize":"1MB","CreatedSince":"2 days ago"},
            {"ID":"sha256:2222222222222222","Repository":"<none>","Tag":"<none>","Containers":"0","UniqueSize":"1MB","SharedSize":"1MB","CreatedSince":"6 days ago"},
            {"ID":"sha256:3333333333333333","Repository":"php","Tag":"8","Containers":"1","UniqueSize":"9MB","SharedSize":"0B","CreatedSince":"1 day ago"}],
          "Volumes":[{"Name":"data","Links":"1","Size":"1GB"},{"Name":"spare","Links":"0","Size":"2MB"}],
          "BuildCache":[{"LastUsedAt":"2024-04-29 15:49:50 +0000 UTC"},{"LastUsedAt":"2026-01-02 10:00:00 +0000 UTC"}]}"#;
        let d = parse_docker_detail(text);
        assert_eq!(d.containers.len(), 1);
        assert_eq!(
            (d.containers[0].id.as_str(), d.containers[0].size),
            ("old", 264_000_000)
        );
        assert_eq!(d.images.len(), 2);
        assert_eq!(d.images[0].id, "nginx:latest");
        assert_eq!(d.images[1].id, "<none> (222222222222)");
        assert_eq!(d.volumes.len(), 1);
        assert_eq!(d.volumes[0].path, "spare");
        assert_eq!(d.cache_last_used, "2026-01-02");
        assert_eq!(parse_docker_detail("not json"), DockerDetail::default());
    }

    #[test]
    fn docker_ids_cannot_be_flags_or_shell() {
        assert!(docker_id_ok("sha256:abc123"));
        assert!(docker_id_ok("my_vol-1.x"));
        for bad in ["", "-f", "a b", "a;b", "$(x)", "a\nb"] {
            assert!(!docker_id_ok(bad), "{bad}");
        }
    }

    #[test]
    fn docker_start_time_is_read_from_systemd() {
        assert_eq!(
            parse_since("ActiveEnterTimestamp=Thu 2026-12-10 11:34:55 -03\n"),
            "2026-12-10 11:34"
        );
        assert_eq!(parse_since("ActiveEnterTimestamp=\n"), "");
    }

    #[test]
    fn docker_things_are_grouped_by_project() {
        let thing = |id: &str, project: &str, size: u64| DockerThing {
            id: id.into(),
            path: id.into(),
            size,
            project: project.into(),
            ..DockerThing::default()
        };
        let d = DockerDetail {
            containers: vec![thing("a", "small", 1), thing("b", "big", 5), thing("c", "", 99)],
            images: vec![thing("i", "big", 10), thing("j", "small", 1)],
            volumes: vec![thing("v", "big", 7)],
            running: vec![("small".into(), "small-web".into())],
            ..DockerDetail::default()
        };
        let g = docker_groups(&d);
        let names: Vec<&str> = g.iter().map(|g| g.project.as_str()).collect();
        assert_eq!(names, ["", "big", "small"]);
        assert_eq!((g[1].size(), g[1].volumes.len()), (15, 1));
        assert_eq!(g[2].running, ["small-web"]);
        assert!(g[1].running.is_empty());
    }

    #[test]
    fn docker_keeps_the_newest_builds_of_each_service() {
        let build = |service: &str, day: usize| DockerThing {
            id: format!("{service}{day}"),
            path: format!("{service}{day}"),
            size: 1,
            service: service.into(),
            created: format!("2026-12-0{day} 10:00"),
            ..DockerThing::default()
        };
        let mut d = DockerDetail {
            images: (1..=5)
                .map(|n| build("app", n))
                .chain((1..=2).map(|n| build("db", n)))
                .collect(),
            ..DockerDetail::default()
        };
        date_and_keep(&mut d);
        let kept: Vec<&str> = d.images.iter().filter(|i| i.keep).map(|i| i.path.as_str()).collect();
        assert_eq!(kept, ["app5", "app4", "app3", "db2", "db1"]);
        assert_eq!(d.images[0].id, "app5, 2026-12-05 10:00");
        assert_eq!(docker_groups(&d)[0].size(), 2);
    }

    #[test]
    fn docker_labels_name_the_project() {
        assert_eq!(label("a=b,com.docker.compose.project=shop,c=d", PROJECT), "shop");
        assert_eq!(label("a=b", PROJECT), "");
        let mut images = vec![DockerThing {
            id: "<none> (487dfa9697eb)".into(),
            path: "487dfa9697eb".into(),
            key: "sha256:487dfa9697ebXX".into(),
            ..DockerThing::default()
        }];
        let inspect = r#"[{"Id":"sha256:487dfa9697ebXX","Config":{"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"php"}}},
            {"Id":"sha256:other","Config":{"Labels":null}}]"#;
        apply_image_labels(&mut images, inspect);
        assert_eq!(
            (images[0].project.as_str(), images[0].id.as_str()),
            ("shop", "php (487dfa9697eb)")
        );
        apply_image_labels(&mut images, "garbage");
        assert_eq!(images[0].project, "shop");
    }
}
