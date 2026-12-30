"""Manifest 的唯一定位与对象路径解析入口。"""
from pathlib import Path


NATIVE_OBJECT_KINDS = ("requirements", "deliveries", "evidence", "policies", "waivers", "adrs")


def manifest_path(repo: Path) -> Path | None:
    return next((repo / name for name in ("engineering/manifest.yaml",
                ".agent-friendly/manifest.yaml", "repo.yaml") if (repo / name).is_file()), None)


def inside(repo: Path, relative: str) -> Path:
    path = repo / relative
    if Path(relative).is_absolute() or ".." in Path(relative).parts or not path.resolve().is_relative_to(repo.resolve()):
        raise ValueError(f"拒绝仓库外路径：{relative}")
    return path


def source_files(repo: Path, manifest: dict, key: str) -> list[Path]:
    found = set()
    for pattern in manifest.get("sources", {}).get(key, []):
        inside(repo, pattern)
        for path in repo.glob(pattern):
            inside(repo, str(path.relative_to(repo)))
            if path.is_file():
                found.add(path.resolve())
    return sorted(found)


def active_alternative_object_models(manifest: dict) -> dict[str, dict]:
    """返回可用于抑制原生脚手架的替代对象模型。

    只有原生 source 显式为空，且 object_models 引用的每个自定义 source 都存在并有路径时才生效。
    这只是 standard fixer 的写入边界，不把替代文件纳入原生对象图，也不代表通过 L2。
    """
    sources = manifest.get("sources") if isinstance(manifest, dict) else None
    models = manifest.get("object_models") if isinstance(manifest, dict) else None
    if not isinstance(sources, dict) or not isinstance(models, dict):
        return {}
    active: dict[str, dict] = {}
    for kind in NATIVE_OBJECT_KINDS:
        model = models.get(kind)
        native_patterns = sources.get(kind)
        if native_patterns != [] or not isinstance(model, dict):
            continue
        keys = model.get("source_keys")
        if not isinstance(keys, list) or not keys:
            continue
        if all(key not in NATIVE_OBJECT_KINDS and isinstance(sources.get(key), list) and sources[key]
               and all(isinstance(pattern, str) and pattern for pattern in sources[key])
               for key in keys):
            active[kind] = model
    return active


def target_dir(repo: Path, manifest: dict, key: str) -> Path:
    patterns = manifest.get("sources", {}).get(key) or []
    if not patterns:
        raise ValueError(f"Manifest 未声明 sources.{key}")
    directory = str(Path(patterns[0]).parent)
    if any(char in directory for char in "*?["):
        raise ValueError(f"sources.{key} 目录不唯一，无法确定生成位置")
    return inside(repo, directory)
