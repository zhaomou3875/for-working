"""Java & Spring Boot 上下文抽取模块：识别 pom.xml 生态画像、分层角色以及跨包/通配符依赖。"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from agent.models import JavaClassContext, ProjectProfile, SpringRole

PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
IMPORT_RE = re.compile(r"^\s*import\s+([\w.*]+)\s*;", re.MULTILINE)
PUBLIC_CLASS_RE = re.compile(r"\bpublic\s+(?:final\s+|abstract\s+)?(?:class|interface|enum|record)\s+(\w+)")
INTERFACE_DECL_RE = re.compile(r"\bpublic\s+interface\s+\w+")


def _strip_xml_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def inspect_project_profile(project_dir: Path) -> ProjectProfile:
    """解析 pom.xml 探测项目是否使用 Spring Boot 以及测试框架依赖（Mockito / AssertJ / MockMvc）。"""
    pom_path = project_dir / "pom.xml"
    if not pom_path.exists():
        return ProjectProfile()

    try:
        root = ET.parse(pom_path).getroot()
    except ET.ParseError:
        return ProjectProfile()

    profile = ProjectProfile()
    artifact_ids: set[str] = set()

    for elem in root.iter():
        tag = _strip_xml_ns(elem.tag)
        if tag == "parent":
            parent_artifact = ""
            parent_version = ""
            for child in elem:
                ctag = _strip_xml_ns(child.tag)
                if ctag == "artifactId" and child.text:
                    parent_artifact = child.text.strip()
                elif ctag == "version" and child.text:
                    parent_version = child.text.strip()
            if parent_artifact == "spring-boot-starter-parent":
                profile.is_spring_boot = True
                profile.spring_boot_version = parent_version
        elif tag == "artifactId" and elem.text:
            artifact_ids.add(elem.text.strip())

    if any(aid.startswith("spring-boot-starter") for aid in artifact_ids):
        profile.is_spring_boot = True
    if "spring-boot-starter-test" in artifact_ids:
        profile.has_mockito = True
        profile.has_assertj = True
    if "spring-boot-starter-web" in artifact_ids or "spring-boot-starter-webflux" in artifact_ids:
        profile.has_mockmvc = True
    if any("mockito" in aid for aid in artifact_ids):
        profile.has_mockito = True
    if any("assertj" in aid for aid in artifact_ids):
        profile.has_assertj = True

    return profile


def classify_spring_role(source_code: str, package_name: str) -> SpringRole:
    """根据注解、接口声明与包路径自动判定 Java 类的 Spring Boot 分层角色。"""
    if "@SpringBootApplication" in source_code:
        return SpringRole.ENTRY_POINT
    if INTERFACE_DECL_RE.search(source_code) or "@Repository" in source_code:
        return SpringRole.REPOSITORY
    if "@RestController" in source_code or "@Controller" in source_code:
        return SpringRole.CONTROLLER
    if "@Service" in source_code:
        return SpringRole.SERVICE
    if "@Component" in source_code:
        return SpringRole.COMPONENT

    pkg_parts = set(package_name.lower().split(".")) if package_name else set()
    if pkg_parts.intersection({"dto", "vo", "entity", "model", "domain", "request", "response"}):
        return SpringRole.DTO_OR_MODEL
    return SpringRole.PLAIN


def discover_java_classes(
    project_dir: Path,
    class_filter: str | None = None,
    skip_non_testable: bool = True,
    exclude_package_prefixes: tuple[str, ...] = (),
) -> list[JavaClassContext]:
    """扫描 src/main/java，提取类源码、Spring 分层角色及同包/显式/通配符 import 依赖。"""
    main_src_root = project_dir / "src" / "main" / "java"
    test_src_root = project_dir / "src" / "test" / "java"
    if not main_src_root.exists():
        raise FileNotFoundError(f"Java main source directory not found: {main_src_root}")

    all_java_files = sorted(main_src_root.rglob("*.java"))
    fqcn_to_source: dict[str, str] = {}
    parsed_entries: list[tuple[Path, str, str, str, list[str], SpringRole]] = []

    for java_file in all_java_files:
        source_code = java_file.read_text(encoding="utf-8")
        pkg_match = PACKAGE_RE.search(source_code)
        package_name = pkg_match.group(1) if pkg_match else ""
        cls_match = PUBLIC_CLASS_RE.search(source_code)
        class_name = cls_match.group(1) if cls_match else java_file.stem
        fqcn = f"{package_name}.{class_name}" if package_name else class_name
        if exclude_package_prefixes and any(fqcn.startswith(prefix) for prefix in exclude_package_prefixes):
            continue
        imports = IMPORT_RE.findall(source_code)
        role = classify_spring_role(source_code, package_name)
        fqcn_to_source[fqcn] = source_code
        parsed_entries.append((java_file, package_name, class_name, source_code, imports, role))

    non_testable_roles = {SpringRole.ENTRY_POINT, SpringRole.REPOSITORY, SpringRole.DTO_OR_MODEL}
    contexts: list[JavaClassContext] = []

    for java_file, package_name, class_name, source_code, imports, role in parsed_entries:
        fqcn = f"{package_name}.{class_name}" if package_name else class_name
        if class_filter:
            if class_filter not in (class_name, fqcn):
                continue
        elif skip_non_testable and role in non_testable_roles:
            # 默认跳过启动入口类、纯仓储接口与纯 DTO 模型，集中算力测试真正含业务逻辑的类
            continue

        # 收集同包类、显式 import 类，以及通配符 import（如 com.example.billing.dto.*）命中的项目类
        wildcard_pkgs = {imp[:-2] for imp in imports if imp.endswith(".*")}
        related_sources: dict[str, str] = {}
        for other_fqcn, other_src in fqcn_to_source.items():
            if other_fqcn == fqcn:
                continue
            other_pkg = other_fqcn.rsplit(".", 1)[0] if "." in other_fqcn else ""
            if other_pkg == package_name or other_fqcn in imports or other_pkg in wildcard_pkgs:
                related_sources[other_fqcn] = other_src

        rel_pkg_path = Path(*package_name.split(".")) if package_name else Path()
        test_path = test_src_root / rel_pkg_path / f"{class_name}Test.java"

        contexts.append(
            JavaClassContext(
                class_name=class_name,
                package_name=package_name,
                fqcn=fqcn,
                source_path=java_file,
                test_path=test_path,
                source_code=source_code,
                spring_role=role,
                related_sources=related_sources,
            )
        )

    return contexts
