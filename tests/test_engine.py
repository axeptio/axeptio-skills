import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from _paths import EXPECTED, FIXTURES

import audit

LATEST = {"android": "1.5.0", "ios": "1.5.0"}
FAKE = "FAKE-DEMO-BEARER-not-a-real-one"


def outcomes(result):
    seen = {}
    for r in result["results"]:
        if r["outcome"] == "finding":
            value = f"finding:{r['file']}"
        elif r["outcome"] == "na":
            value = f"na:{r['reason']}"
        else:
            value = r["outcome"]
        seen.setdefault(r["id"], []).append(value)
    return {k: sorted(v) if len(v) > 1 else v[0] for k, v in seen.items()}


def write(root, files):
    for rel, text in files.items():
        p = pathlib.Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


class FixtureTest(unittest.TestCase):
    def test_fixtures_match_expected(self):
        for exp in sorted(EXPECTED.glob("*.json")):
            with self.subTest(fixture=exp.stem):
                got = outcomes(audit.scan(FIXTURES / exp.stem, LATEST))
                self.assertEqual(got, json.loads(exp.read_text()))

    def test_scan_is_deterministic(self):
        for fx in ("android-violating", "ios-violating"):
            a = json.dumps(audit.scan(FIXTURES / fx, LATEST), sort_keys=True)
            b = json.dumps(audit.scan(FIXTURES / fx, LATEST), sort_keys=True)
            self.assertEqual(a, b)

    def test_token_never_in_output(self):
        for fx in ("android-violating", "ios-violating"):
            text = json.dumps(audit.scan(FIXTURES / fx, LATEST))
            self.assertNotIn(FAKE, text)
            self.assertNotIn("DEMO-BEARER", text)

    def test_findings_carry_lines_and_catalogue_fields(self):
        res = audit.scan(FIXTURES / "android-violating", LATEST)
        for r in res["results"]:
            if r["outcome"] == "finding":
                self.assertTrue(r["lines"], r["id"])
                self.assertTrue(all(isinstance(n, int) and n > 0 for n in r["lines"]))
                for key in ("severity", "check", "expected", "guide", "category", "def"):
                    self.assertTrue(r[key], (r["id"], key))

    def test_detection_meta(self):
        res = audit.scan(FIXTURES / "ios-compliant", LATEST)
        self.assertEqual(res["meta"]["platforms"], ["ios"])
        self.assertEqual(res["meta"]["flows"], ["brands"])
        self.assertEqual(res["meta"]["sdk_versions"], {"ios": "1.5.0"})
        self.assertTrue(res["meta"]["evidence"]["ios"])

    def test_meta_carries_guide_ref(self):
        res = audit.scan(FIXTURES / "android-compliant", LATEST)
        self.assertEqual(res["meta"]["guide_ref"], "v0.2.0")
        self.assertNotIn("guide_commit", res["meta"])


class SnippetTest(unittest.TestCase):
    def scan(self, files, latest=LATEST):
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            return outcomes(audit.scan(d, latest))

    def test_no_sdk_raises(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"main.py": "print('hi')\n"})
            with self.assertRaises(audit.NoSdkError):
                audit.scan(d, LATEST)

    def test_tcf_flow_makes_tc_string_checks_manual(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.5.0") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nval s = AxeptioService.Publisher\nAxeptioSDK.getTcfTcString { }\n",
        })
        self.assertEqual(got["AND-08"], "manual")
        self.assertEqual(got["AND-07"], "na:flow-tcf")

    def test_ios_tcf_and_no_firebase(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}',
            "App/A.swift": "import AxeptioSDK\nlet c = LocalConfigurationModel(cookiesConfiguration: .flowType(.tcf))\n",
        })
        self.assertEqual(got["IOS-09"], "manual")
        self.assertEqual(got["IOS-08"], "na:flow-tcf")

    def test_brands_without_firebase_is_na(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.5.0") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        })
        self.assertEqual(got["AND-07"], "na:no-google-sdk")
        self.assertEqual(got["AND-06"], "na:no-sign-out")
        self.assertEqual(got["AND-09"], "na:no-webview")
        self.assertEqual(got["WV-01"], "na:no-webview")

    def test_webview_without_axeptio_token_is_manual(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.5.0") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nimport android.webkit.WebView\nfun f(w: WebView) = w.loadUrl(\"https://x\")\n",
        })
        self.assertEqual(got["AND-09"], "manual")
        self.assertEqual(got["WV-01"], "na:no-axeptio-token")

    def test_major_behind_is_high(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {
                "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:0.9.0") }\n',
                "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
            })
            res = audit.scan(d, LATEST)
        ver = [r for r in res["results"] if r["id"] == "VER-01"][0]
        self.assertEqual((ver["outcome"], ver["severity"]), ("finding", "HIGH"))

    def test_minor_behind_is_medium_and_offline_is_manual(self):
        files = {
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.3.0") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        }
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            res = audit.scan(d, LATEST)
            off = outcomes(audit.scan(d, {}))
        ver = [r for r in res["results"] if r["id"] == "VER-01"][0]
        self.assertEqual(ver["severity"], "MEDIUM")
        self.assertEqual(off["VER-01"], "manual")

    def test_ios_toolchain_below_minimum(self):
        got = self.scan({
            "Package.swift": '// swift-tools-version:5.7\nlet p = Package(platforms: [.iOS(.v16)], dependencies: [.package(url: "https://github.com/axeptio/native-ios-sdk.git", from: "1.5.0")])\n',
            "Sources/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["VER-03"], "finding:Package.swift")
        self.assertEqual(got["VER-01"], "pass")

    def test_ios_branch_requirement_is_floating(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk",\n"state":{"branch":"master","revision":"abc"}}]}',
            "App/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["VER-02"], "finding:Package.resolved")
        self.assertEqual(got["VER-01"], "manual")

    GRADLE = 'dependencies { implementation("io.axeptio:sdk:1.5.0") }\n'

    def test_ignored_local_secret_is_not_a_finding(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-q", d], check=True)
            write(d, {
                ".gitignore": "local.properties\n",
                "local.properties": "axeptioToken=Abc123Def456Ghi789\n",
                "app/build.gradle.kts": self.GRADLE,
                "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app) {\n    token = BuildConfig.AXEPTIO_TOKEN\n}\n",
            })
            got = outcomes(audit.scan(d, LATEST))
        self.assertEqual(got["AND-01"], "pass")

    def test_committed_local_properties_is_a_finding(self):
        got = self.scan({
            "local.properties": "axeptioToken=Abc123Def456Ghi789\n",
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app) {\n    token = BuildConfig.AXEPTIO_TOKEN\n}\n",
        })
        self.assertEqual(got["AND-01"], "finding:local.properties")

    def test_same_line_debug_guard(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nenvironment = if (BuildConfig.DEBUG) AxeptioEnvironment.Staging else AxeptioEnvironment.Production\n",
        })
        self.assertEqual(got["AUTH-04"], "pass")

    def test_key_name_constant_is_not_a_token(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": 'import io.axeptio.sdk.AxeptioSDK\nconst val TOKEN_KEY = "axeptio_token_param"\nAxeptioSDK.initialize(app) {\n    token = BuildConfig.AXEPTIO_TOKEN\n}\n',
        })
        self.assertEqual(got["AND-01"], "pass")

    def test_build_config_field_literal_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE + 'android { defaultConfig { buildConfigField("String", "AXEPTIO_TOKEN", "\\"Abc123Def456Ghi789\\"") } }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app) {\n    token = BuildConfig.AXEPTIO_TOKEN\n}\n",
        })
        self.assertEqual(got["AND-01"], "finding:app/build.gradle.kts")

    def test_strings_xml_token_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/main/res/values/strings.xml": '<resources>\n<string name="axeptio_token">Abc123Def456Ghi789</string>\n</resources>\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app) {\n    token = getString(R.string.axeptio_token)\n}\n",
        })
        self.assertEqual(got["AND-01"], "finding:app/src/main/res/values/strings.xml")

    def test_no_token_argument_found_is_manual(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app, config)\n",
        })
        self.assertEqual(got["AND-01"], "manual")

    def test_ios_initialize_in_helper_called_from_main(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}',
            "App/MyApp.swift": "import SwiftUI\n@main\nstruct MyApp: App {\n    init() { ConsentSetup.start() }\n}\n",
            "App/ConsentSetup.swift": "import AxeptioSDK\nenum ConsentSetup {\n    static func start() {\n        Task { await Axeptio.shared.initialize(with: config) }\n    }\n}\n",
        })
        self.assertEqual(got["IOS-02"], "pass")

    def test_gradle_variable_version_is_resolved(self):
        got = self.scan({
            "app/build.gradle.kts": 'val axeptioVersion = providers.gradleProperty("axeptioVersion").getOrElse("1.3.0")\ndependencies { implementation("io.axeptio:sdk:$axeptioVersion") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        })
        self.assertEqual(got["VER-01"], "finding:app/build.gradle.kts")

    def test_label_text_is_not_a_token(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/main/res/values/strings.xml": '<resources>\n<string name="config_label_token">Bearer token</string>\n</resources>\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.initialize(app) {\n    token = BuildConfig.AXEPTIO_TOKEN\n}\n",
        })
        self.assertEqual(got["AND-01"], "pass")

    def test_listener_on_error_in_another_file(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.setEventListener(Logger)\n",
            "app/src/Logger.kt": "object Logger : AxeptioEventListener {\n    override fun onError(error: AxeptioError) {}\n}\n",
        })
        self.assertEqual(got["AND-12"], "pass")

    def test_bearer_in_query_string_is_auth02(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {
                "app/build.gradle.kts": self.GRADLE,
                "app/src/App.kt": 'import io.axeptio.sdk.AxeptioSDK\nval u = "$base/page?key=$authToken"\n',
            })
            res = audit.scan(d, LATEST)
        hit = [r for r in res["results"] if r["id"] == "AUTH-02"][0]
        self.assertEqual((hit["outcome"], hit["lines"]), ("finding", [2]))

    def test_android_min_sdk_floor_is_26(self):
        for declaration in ("minSdk = {}", "minSdkVersion {}"):
            for level, expected in ((25, "finding:app/build.gradle.kts"), (26, "pass"), (32, "pass"), (33, "pass")):
                with self.subTest(declaration=declaration, level=level):
                    got = self.scan({
                        "app/build.gradle.kts": self.GRADLE + "android {\n    compileSdk = 36\n    " + declaration.format(level) + "\n}\nkotlin { jvmToolchain(21) }\n",
                        "gradle/libs.versions.toml": '[versions]\nkotlin = "2.2.0"\n',
                        "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
                    })
                    self.assertEqual(got["VER-03"], expected)

    def test_partial_android_toolchain_is_manual(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE + "android { compileSdk = 36 }\n",
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        })
        self.assertEqual(got["VER-03"], "manual")

    def test_initialize_outside_on_create_in_application_file(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/main/AndroidManifest.xml": '<application android:name=".App" />\n',
            "app/src/App.kt": ("import io.axeptio.sdk.AxeptioSDK\nclass App : Application() {\n    override fun onCreate() { super.onCreate() }\n}\n"
                               "fun later(app: Application) {\n    AxeptioSDK.initialize(app) { token = BuildConfig.T }\n}\n"),
        })
        self.assertEqual(got["AND-02"], "finding:app/src/App.kt")

    README_APP = ("import io.axeptio.sdk.AxeptioSDK\nclass App : Application() {\n    override fun onCreate() {\n        super.onCreate()\n"
                  "        AxeptioSDK.setEventListener(object : AxeptioEventListener {\n"
                  "            override fun onError(error: AxeptioError) { Log.w(\"App\", error.message) }\n        })\n")

    def and02(self, files):
        return self.scan({"app/build.gradle.kts": self.GRADLE,
                          "app/src/main/AndroidManifest.xml": '<application android:name=".App" />\n', **files})["AND-02"]

    def test_readme_listener_before_initialize_in_on_create_passes(self):
        app = self.README_APP + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_fun_inside_string_or_comment_is_ignored(self):
        for noise in ('        val marker = "fun fake() {"\n',
                      '        val raw = """\n        fun fake() {\n        """\n',
                      "        // fun fake() {\n",
                      "        /* fun fake() {\n        */\n"):
            with self.subTest(noise=noise):
                app = self.README_APP + noise + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n"
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_fun_inside_nested_block_comment_is_ignored(self):
        app = (self.README_APP + "        /* outer /* inner */ fun fake() { */\n"
               + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_expression_body_fun_does_not_enclose_the_next_line(self):
        app = (self.README_APP + "        tag()\n    }\n}\nfun tag() = \"App\"\n"
               "val ready = AxeptioSDK.initialize(app) { token = BuildConfig.T }\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_activity_on_create_in_application_file_is_a_finding(self):
        app = (self.README_APP + "    }\n}\nclass MainActivity : AppCompatActivity() {\n"
               "    override fun onCreate(b: Bundle?) {\n        super.onCreate(b)\n"
               "        AxeptioSDK.initialize(application) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_bodiless_nested_class_above_on_create_passes(self):
        app = (self.README_APP.replace("class App : Application() {\n", "class App : Application() {\n    class Marker\n")
               + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_closed_fun_before_top_level_initialize_is_a_finding(self):
        app = (self.README_APP + "        a()\n    }\n}\nfun a() {}\n"
               "val x = AxeptioSDK.initialize(app) { token = BuildConfig.T }\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_uncalled_extension_fun_is_a_finding(self):
        app = (self.README_APP + "    }\n}\nfun Application.setup() {\n"
               "    AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_extension_fun_called_from_on_create_passes(self):
        app = (self.README_APP + "        setup()\n    }\n}\nfun Application.setup() {\n"
               "    AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_companion_object_on_create_is_a_finding(self):
        app = (self.README_APP + "    }\n    companion object {\n        fun onCreate() {\n"
               "            AxeptioSDK.initialize(app) { token = BuildConfig.T }\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    JAVA_APP = ("import io.axeptio.sdk.AxeptioSDK;\npublic class App extends Application {\n    private final Handler h = new Handler();\n"
                "    @Override\n    public void onCreate() {\n        super.onCreate();\n"
                "        AxeptioSDK.setEventListener(new AxeptioEventListener() {\n"
                "            @Override public void onError(AxeptioError e) { Log.w(\"App\", \"fun x() {\"); }\n        });\n")

    def test_java_initialize_in_application_on_create_passes(self):
        app = self.JAVA_APP + "        AxeptioSDK.initialize(this, options);\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_java_initialize_in_activity_is_a_finding(self):
        self.assertEqual(self.and02({
            "app/src/App.java": self.JAVA_APP + "    }\n}\n",
            "app/src/MainActivity.java": ("import io.axeptio.sdk.AxeptioSDK;\npublic class MainActivity extends AppCompatActivity {\n"
                                          "    @Override\n    protected void onCreate(Bundle b) {\n        super.onCreate(b);\n"
                                          "        AxeptioSDK.initialize(getApplication(), options);\n    }\n}\n"),
        }), "finding:app/src/MainActivity.java")

    JAVA_SETUP = "    private boolean setup() {\n        AxeptioSDK.initialize(this, options);\n        return true;\n    }\n}\n"

    def test_java_uncalled_non_void_method_is_a_finding(self):
        app = self.JAVA_APP + "    }\n" + self.JAVA_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_java_initialize_in_constructor_is_a_finding(self):
        app = self.JAVA_APP + "    }\n    public App() {\n        AxeptioSDK.initialize(this, options);\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_java_non_void_method_called_from_on_create_passes(self):
        app = self.JAVA_APP + "        setup();\n    }\n" + self.JAVA_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_java_constructor_call_in_uncalled_method_is_a_finding(self):
        app = (self.JAVA_APP + "    }\n    private void setup() {\n        Foo f = new Foo(this);\n"
               "        AxeptioSDK.initialize(this, options);\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_generic_extension_fun_called_with_type_arguments_passes(self):
        app = (self.README_APP + "        setup<Int>()\n    }\n}\nfun <T> Application.setup() {\n"
               "    AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_call_inside_comment_is_not_a_call(self):
        app = (self.README_APP.replace("super.onCreate()\n", "super.onCreate() // setup()\n")
               + "    }\n}\nfun Application.setup() {\n    AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_block_comments_do_not_nest(self):
        self.assertEqual(self.and02({
            "app/src/App.java": self.JAVA_APP + "        /* old: /* Helper.setup(this); */\n        Helper.setup(this);\n    }\n}\n",
            "app/src/Helper.java": ("import io.axeptio.sdk.AxeptioSDK;\nclass Helper {\n    static void setup(Application a) {\n"
                                    "        AxeptioSDK.initialize(a, options);\n    }\n}\n"),
        }), "pass")

    def test_bodiless_interface_fun_is_not_a_call(self):
        app = (self.README_APP + "    }\n}\ninterface Callback { fun setup() }\nfun Application.setup() {\n"
               "    AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_bodiless_interface_method_is_not_a_call(self):
        app = self.JAVA_APP + "    }\n" + self.JAVA_SETUP + "interface Callback {\n    void setup();\n}\n"
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_java_constructor_call_in_called_method_passes(self):
        app = (self.JAVA_APP + "        setup();\n    }\n    private void setup() {\n        Foo f = new Foo(this);\n"
               "        AxeptioSDK.initialize(this, options);\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    KT_SETUP = "    private fun setup() {\n        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n"
    JAVA_VOID_SETUP = "    private void setup() {\n        AxeptioSDK.initialize(this, options);\n    }\n}\n"

    def test_java_call_only_from_constructor_is_a_finding(self):
        app = self.JAVA_APP + "    }\n    public App() {\n        super();\n        setup();\n    }\n" + self.JAVA_VOID_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_call_only_from_init_block_is_a_finding(self):
        app = self.README_APP + "    }\n    init { setup() }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_call_only_from_lifecycle_listener_is_a_finding(self):
        app = (self.README_APP + "        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {\n"
               "            override fun onActivityCreated(a: Activity, b: Bundle?) { setup() }\n        })\n    }\n" + self.KT_SETUP)
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_call_only_from_anonymous_class_is_a_finding(self):
        app = (self.JAVA_APP + "        registerActivityLifecycleCallbacks(new Callbacks() {\n"
               "            @Override public void onActivityCreated(Activity a, Bundle b) { setup(); }\n        });\n    }\n"
               + self.JAVA_VOID_SETUP)
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_same_named_fun_called_from_another_class_is_a_finding(self):
        app = (self.README_APP + "    }\n" + self.KT_SETUP + "class MainActivity : AppCompatActivity() {\n"
               "    override fun onCreate(b: Bundle?) { setup() }\n    private fun setup() { }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_recursive_self_call_only_is_a_finding(self):
        app = (self.README_APP + "    }\n    private fun setup(n: Int) {\n        if (n > 0) setup(n - 1)\n"
               "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_call_from_on_create_passes(self):
        app = self.README_APP + "        setup()\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_transitive_call_from_on_create_passes(self):
        app = self.README_APP + "        a()\n    }\n    private fun a() { setup() }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_function_reference_from_on_create_passes(self):
        app = self.README_APP + "        Handler(mainLooper).post(::setup)\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_call_in_if_block_after_constructor_call_passes(self):
        app = self.JAVA_APP + "        Foo f = new Foo(this);\n        if (ready) { setup(); }\n    }\n" + self.JAVA_VOID_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_java_statement_block_is_not_a_method(self):
        app = (self.JAVA_APP + "        setup();\n    }\n    private void setup() {\n        if (debug) log(); else synchronized (lock) {\n"
               "            AxeptioSDK.initialize(this, options);\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_multiline_expression_body_called_from_on_create_passes(self):
        app = (self.README_APP + "        initConsent()\n    }\n    private fun initConsent() =\n"
               "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_multiline_expression_body_transitive_call_passes(self):
        app = self.README_APP + "        a()\n    }\n    private fun a() =\n        setup()\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_second_registered_application_does_not_override_pass(self):
        app = self.README_APP + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n"
        self.assertEqual(self.and02({
            "app/src/App.kt": app,
            "app/src/main/TestApp.kt": "class TestApp : Application() {\n    override fun onCreate() { super.onCreate() }\n}\n",
            "app/src/test/AndroidManifest.xml": '<application android:name=".TestApp" />\n',
        }), "pass")

    def test_commented_out_initialize_is_not_a_pass(self):
        for dead in ("// AxeptioSDK.initialize(this) { }", "/* AxeptioSDK.initialize(this) { } */",
                     'Log.d("App", "AxeptioSDK.initialize(this)")'):
            with self.subTest(dead=dead):
                app = self.README_APP + "        " + dead + "\n    }\n}\n"
                self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_commented_out_initialize_is_not_a_pass(self):
        for dead in ("// AxeptioSDK.initialize(this, options);", "/* AxeptioSDK.initialize(this, options); */",
                     'Log.d("App", "AxeptioSDK.initialize(this)");'):
            with self.subTest(dead=dead):
                app = self.JAVA_APP + "        " + dead + "\n    }\n}\n"
                self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    KT_HELPER = ("import io.axeptio.sdk.AxeptioSDK\nobject ConsentHelper {\n    fun initialize(app: Application) {\n"
                 "        AxeptioSDK.initialize(app) { token = BuildConfig.T }\n    }\n}\n")

    def test_same_named_fun_in_other_class_holding_init_is_a_finding(self):
        app = (self.README_APP + "        setup()\n    }\n    private fun setup() { }\n}\nclass MainActivity : AppCompatActivity() {\n"
               "    fun setup() {\n        AxeptioSDK.initialize(application) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_same_named_method_in_nested_class_holding_init_is_a_finding(self):
        app = (self.JAVA_APP + "        setup();\n    }\n    private void setup() { }\n    static class Inner {\n"
               "        static void setup() {\n            AxeptioSDK.initialize(app, options);\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_java_qualified_call_to_nested_class_passes(self):
        app = (self.JAVA_APP + "        Inner.setup(this);\n    }\n    static class Inner {\n"
               "        static void setup(Application app) {\n            AxeptioSDK.initialize(app, options);\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_same_name_on_other_receiver_in_other_file_is_a_finding(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "        MobileAds.initialize(this)\n    }\n}\n",
            "app/src/ConsentHelper.kt": self.KT_HELPER,
        }), "finding:app/src/ConsentHelper.kt")

    def test_qualified_call_to_object_in_other_file_passes(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "        ConsentHelper.initialize(this)\n    }\n}\n",
            "app/src/ConsentHelper.kt": self.KT_HELPER,
        }), "pass")

    def test_top_level_fun_in_other_file_called_from_on_create_passes(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "        initConsent(this)\n    }\n}\n",
            "app/src/Consent.kt": ("import io.axeptio.sdk.AxeptioSDK\nfun initConsent(app: Application) {\n"
                                   "    AxeptioSDK.initialize(app) { token = BuildConfig.T }\n}\n"),
        }), "pass")

    def test_companion_member_called_from_on_create_passes(self):
        for call in ("setup()", "App.setup()"):
            with self.subTest(call=call):
                app = (self.README_APP + "        " + call + "\n    }\n    companion object {\n        fun setup() {\n"
                       "            AxeptioSDK.initialize(app) { token = BuildConfig.T }\n        }\n    }\n}\n")
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_this_qualified_call_from_on_create_passes(self):
        app = self.README_APP + "        this.setup()\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_call_on_other_expression_is_not_a_member_call(self):
        app = self.README_APP + "        helper().setup()\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_call_on_unrelated_receiver_in_same_file_is_a_finding(self):
        app = (self.README_APP + "        MobileAds.setup()\n    }\n}\nclass MainActivity : AppCompatActivity() {\n"
               "    fun setup() {\n        AxeptioSDK.initialize(application) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_other_member_of_object_in_other_file_is_a_finding(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "        ConsentHelper.prepare(this)\n    }\n}\n",
            "app/src/ConsentHelper.kt": self.KT_HELPER,
        }), "finding:app/src/ConsentHelper.kt")

    def test_nested_generic_bound_fun_called_from_on_create_passes(self):
        app = (self.README_APP + "        setup<Int>()\n    }\n    private fun <T : Comparable<T>> setup() {\n"
               "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_backtick_fun_called_from_on_create_passes(self):
        app = (self.README_APP + "        `init consent`()\n    }\n    private fun `init consent`() {\n"
               "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_call_inside_string_template_passes(self):
        for log in ('Log.d("App", "ready: ${setup()}")', 'Log.d("App", "${format("%s", setup())}")'):
            with self.subTest(log=log):
                app = self.README_APP + "        " + log + "\n    }\n" + self.KT_SETUP
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_string_is_never_a_template(self):
        app = self.JAVA_APP + '        Log.d("App", "${setup()}");\n    }\n' + self.JAVA_VOID_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    KT_INIT = "AxeptioSDK.initialize(this) { token = BuildConfig.T }"

    def test_uncalled_local_fun_in_on_create_is_a_finding(self):
        app = self.README_APP + "        fun local() {\n            " + self.KT_INIT + "\n        }\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_nested_interface_on_create_is_a_finding(self):
        app = self.README_APP + "    }\n    interface Hook {\n        fun onCreate() {\n            " + self.KT_INIT + "\n        }\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_bodiless_interface_fun_before_top_level_initialize_is_a_finding(self):
        app = (self.README_APP + "        setup()\n    }\n    private fun setup() {}\n}\ninterface Callback { fun setup() }\n"
               "val ready = AxeptioSDK.initialize(app) { }\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_generic_anonymous_class_is_a_finding(self):
        app = (self.JAVA_APP + "        registerCallbacks(new Callback<Foo>() {\n            @Override public void onDone(Foo f) { setup(); }\n"
               "        });\n    }\n" + self.JAVA_VOID_SETUP)
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_default_lambda_argument_fun_called_from_on_create_passes(self):
        for default in ("{}", "{ a(); b() }"):
            with self.subTest(default=default):
                app = (self.README_APP + "        setup()\n    }\n    private fun setup(onDone: () -> Unit = " + default + ") {\n"
                       "        " + self.KT_INIT + "\n    }\n}\n")
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_multiline_signature_with_default_argument_passes(self):
        app = (self.README_APP + "        setup()\n    }\n    private fun setup(\n        x: Int = 1,\n    ) {\n"
               "        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_char_literal_quote_does_not_open_a_string(self):
        app = self.README_APP + "        if (c == '\"') setup() else log(\"x\")\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_array_return_method_called_passes(self):
        app = (self.JAVA_APP + "        setup();\n    }\n    private int[] setup() {\n        AxeptioSDK.initialize(this, options);\n"
               "        return null;\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_one_line_expression_body_holding_initialize_passes(self):
        app = self.README_APP + "        setup()\n    }\n    private fun setup() = " + self.KT_INIT + "\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_nested_looking_comment_above_on_create_passes(self):
        app = ("import io.axeptio.sdk.AxeptioSDK;\npublic class App extends Application {\n    /* order /* matters */\n"
               "    @Override\n    public void onCreate() {\n        super.onCreate();\n        AxeptioSDK.initialize(this, options);\n"
               "    }\n    /* end */\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "pass")

    def test_bodiless_reached_fun_does_not_enclose_code_after_its_class(self):
        app = ("import io.axeptio.sdk.AxeptioSDK\nabstract class App : Application() {\n    override fun onCreate() {\n"
               "        super.onCreate()\n        setup()\n    }\n    abstract fun setup()\n}\n"
               "val ready = AxeptioSDK.initialize(app) { }\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_recursive_call_from_on_create_passes(self):
        app = (self.README_APP + "        setup(3)\n    }\n    private fun setup(n: Int) {\n        if (n > 0) setup(n - 1)\n"
               "        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_second_application_in_same_file_does_not_override_pass(self):
        app = (self.README_APP + "        " + self.KT_INIT + "\n    }\n}\n"
               "class TestApp : Application() {\n    override fun onCreate() { super.onCreate() }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app,
                                     "app/src/test/AndroidManifest.xml": '<application android:name=".TestApp" />\n'}), "pass")

    KT_MANAGER = ("import io.axeptio.sdk.AxeptioSDK\nclass ConsentManager @Inject constructor() {\n    fun init(app: Application) {\n"
                  "        AxeptioSDK.initialize(app) { token = BuildConfig.T }\n    }\n}\n")
    KT_APP_HEAD = "import io.axeptio.sdk.AxeptioSDK\n@HiltAndroidApp\nclass App : Application() {\n"

    def kt_app(self, members, body):
        return self.KT_APP_HEAD + members + "    override fun onCreate() {\n        super.onCreate()\n" + body + "    }\n}\n"

    def test_injected_instance_call_from_on_create_passes(self):
        app = self.kt_app("    @Inject lateinit var consentManager: ConsentManager\n", "        consentManager.init(this)\n")
        self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}), "pass")

    def test_constructed_instance_call_from_on_create_passes(self):
        for members, body in (("", "        ConsentManager().init(this)\n"),
                              ("    private val consent by lazy { ConsentManager() }\n", "        consent.init(this)\n"),
                              ("", "        get<ConsentManager>().init(this)\n")):
            with self.subTest(body=body):
                app = self.kt_app(members, body)
                self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}), "pass")
        same_file = self.kt_app("", "        ConsentManager().init(this)\n") + self.KT_MANAGER.split("\n", 1)[1]
        self.assertEqual(self.and02({"app/src/App.kt": same_file}), "pass")

    def test_instance_of_other_type_is_a_finding(self):
        for member in ("    @Inject lateinit var ads: AdsManager\n", "    private val ads by lazy { AdsManager() }\n",
                       "    private val ads = AdsManager()\n", "    private val ads = get<AdsManager>()\n"):
            with self.subTest(member=member):
                app = self.kt_app(member, "        ads.init(this)\n")
                self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}),
                                 "finding:app/src/ConsentManager.kt")

    def test_unqualified_call_to_member_in_other_file_is_a_finding(self):
        app = self.kt_app("", "        init(this)\n")
        self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}),
                         "finding:app/src/ConsentManager.kt")

    def test_object_member_on_lowercase_receiver_is_a_finding(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "        helper.initialize(this)\n    }\n}\n",
            "app/src/ConsentHelper.kt": self.KT_HELPER,
        }), "finding:app/src/ConsentHelper.kt")

    def test_extension_fun_called_on_expression_passes(self):
        app = (self.README_APP + "        (this as Context).setup()\n    }\n}\nfun Context.setup() {\n"
               "    " + self.KT_INIT + "\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_let_receiver_on_own_member_passes(self):
        app = self.README_APP + "        this.let { it.setup() }\n    }\n" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    KT_TOP_INIT = "fun initialize(app: Application) {\n    AxeptioSDK.initialize(app) { token = BuildConfig.T }\n}\n"

    def test_top_level_fun_called_on_other_receiver_is_a_finding(self):
        on_create = self.README_APP + "        MobileAds.initialize(this)\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": on_create + self.KT_TOP_INIT}), "finding:app/src/App.kt")
        on_expr = self.README_APP + "        MobileAds.getInstance().initialize(this)\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": on_expr + self.KT_TOP_INIT}), "finding:app/src/App.kt")
        self.assertEqual(self.and02({"app/src/App.kt": on_create,
                                     "app/src/Consent.kt": "import io.axeptio.sdk.AxeptioSDK\n" + self.KT_TOP_INIT}),
                         "finding:app/src/Consent.kt")

    def test_package_qualified_top_level_fun_passes(self):
        on_create = self.README_APP + "        com.acme.consent.initialize(this)\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": on_create,
                                     "app/src/Consent.kt": "import io.axeptio.sdk.AxeptioSDK\n" + self.KT_TOP_INIT}), "pass")

    def test_template_lambda_in_fun_above_on_create_passes(self):
        for member in ('    private fun dump() { Log.d("t", "${modules.joinToString { it.name }}") }\n',
                       '    private val tag = "${if (debug) "}" else ""}"\n'):
            with self.subTest(member=member):
                app = self.README_APP.replace("class App : Application() {\n", "class App : Application() {\n" + member)
                app += "        " + self.KT_INIT + "\n    }\n}\n"
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_template_lambda_does_not_hide_init_block(self):
        app = (self.README_APP + '        Log.d("t", "${names.joinToString { it }}")\n    }\n'
               "    init { AxeptioSDK.initialize(app) { } }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_deeply_nested_generic_bound_fun_passes(self):
        for call in ("setup<Int>()", "setup<Map<String, List<Int>>>()"):
            with self.subTest(call=call):
                app = (self.README_APP + "        " + call + "\n    }\n    private fun <T : Map<String, List<T>>> setup() {\n"
                       "        " + self.KT_INIT + "\n    }\n}\n")
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_escaped_template_is_not_a_call(self):
        app = self.README_APP + '        Log.d("t", "\\${setup()}")\n    }\n' + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    JAVA_APP_CALLS = ("import io.axeptio.sdk.AxeptioSDK;\npublic class App extends Application {\n    @Override\n"
                      "    public void onCreate() {\n        super.onCreate();\n")

    def test_java_enum_singleton_call_passes(self):
        self.assertEqual(self.and02({
            "app/src/App.java": self.JAVA_APP_CALLS + "        ConsentInit.INSTANCE.start(this);\n    }\n}\n",
            "app/src/ConsentInit.java": ("import io.axeptio.sdk.AxeptioSDK;\npublic enum ConsentInit {\n    INSTANCE;\n"
                                         "    public void start(Application a) { AxeptioSDK.initialize(a, options); }\n}\n"),
        }), "pass")

    def test_java_interface_static_call_passes(self):
        self.assertEqual(self.and02({
            "app/src/App.java": self.JAVA_APP_CALLS + "        ConsentInit.start(this);\n    }\n}\n",
            "app/src/ConsentInit.java": ("import io.axeptio.sdk.AxeptioSDK;\npublic interface ConsentInit {\n"
                                         "    static void start(Application a) { AxeptioSDK.initialize(a, options); }\n}\n"),
        }), "pass")

    def test_java_statement_block_in_instance_initializer_is_not_a_method(self):
        app = (self.JAVA_APP_CALLS + "        synchronized (lock) { }\n    }\n"
               "    { if (debug) log(); else synchronized (lock) { AxeptioSDK.initialize(this, options); } }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_backtick_function_reference_passes(self):
        app = (self.README_APP + "        Handler(mainLooper).post(::`init consent`)\n    }\n    private fun `init consent`() {\n"
               "        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_abstract_fun_before_property_initializer_is_a_finding(self):
        app = ("import io.axeptio.sdk.AxeptioSDK\nabstract class App : Application() {\n    override fun onCreate() {\n"
               "        super.onCreate()\n        setup()\n    }\n    abstract fun setup()\n"
               "    val ready = AxeptioSDK.initialize(this) { }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_this_call_does_not_reach_other_class_member(self):
        app = (self.README_APP + "        this.setup()\n    }\n}\nclass MainActivity : AppCompatActivity() {\n"
               "    fun setup() {\n        AxeptioSDK.initialize(application) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_anonymous_object_member_is_not_in_scope(self):
        app = (self.README_APP + "        val l = object : Listener {\n            fun setup() {\n                " + self.KT_INIT
               + "\n            }\n        }\n        setup()\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_local_class_declaration_is_not_a_call(self):
        app = (self.README_APP + "        class Setup()\n    }\n    private fun Setup() {\n        " + self.KT_INIT
               + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_anonymous_class_declaration_is_not_a_call(self):
        app = (self.JAVA_APP_CALLS + "        Object o = new Setup() { };\n    }\n    void Setup() {\n"
               "        AxeptioSDK.initialize(this, options);\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_nested_class_named_like_application_is_not_seeded(self):
        app = (self.README_APP + "    }\n}\nclass Holder {\n    class App {\n        fun onCreate() {\n            " + self.KT_INIT
               + "\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_java_constructor_is_never_reached(self):
        app = self.JAVA_APP_CALLS + "        new App();\n    }\n    public App() {\n        setup();\n    }\n" + self.JAVA_VOID_SETUP
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_nested_lambda_template_call_passes(self):
        app = self.README_APP + '        Log.d("t", "${run { if (x) { setup() } }}")\n    }\n' + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_primary_constructor_property_keeps_class_open(self):
        app = (self.README_APP + "        ConsentManager(this).init()\n    }\n}\nclass ConsentManager(val app: Application) {\n"
               "    fun init() {\n        AxeptioSDK.initialize(app) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_char_literal_brace_in_template_passes(self):
        app = self.README_APP + """        Log.d("t", "${if (c == '}') setup() else 0}")\n    }\n""" + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_escaped_quote_before_template_passes(self):
        app = self.README_APP + '        Log.d("t", "say \\"hi\\" ${setup()}")\n    }\n' + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_constructor_call_is_not_a_method_call(self):
        app = (self.JAVA_APP_CALLS + "        new Setup(this);\n    }\n    void Setup() {\n"
               "        AxeptioSDK.initialize(this, options);\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_expression_body_string_does_not_take_the_next_block(self):
        app = (self.README_APP + "        tag()\n    }\n    private fun tag() = \"App\"\n    init { setup() }\n" + self.KT_SETUP)
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_bodiless_member_of_nested_class_does_not_take_the_next_block(self):
        app = (self.README_APP + "        Inner.setup()\n    }\n    abstract class Inner {\n        abstract fun setup()\n    }\n"
               "    init { AxeptioSDK.initialize(this) { } }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_anonymous_object_property_member_is_not_a_class_member(self):
        app = (self.README_APP + "        App.setup()\n    }\n    private val listener = object : Listener {\n        fun setup() {\n"
               "            " + self.KT_INIT + "\n        }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_escaped_quote_does_not_end_the_string(self):
        app = self.README_APP + '        Log.d("t", "a \\" fun x() { ")\n        ' + self.KT_INIT + "\n    }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    KT_ABSTRACT_APP = ("import io.axeptio.sdk.AxeptioSDK\nabstract class App : Application() {\n    override fun onCreate() {\n"
                       "        super.onCreate()\n        setup()\n    }\n    abstract fun setup()\n")

    def test_bodiless_fun_does_not_take_an_init_block(self):
        app = self.KT_ABSTRACT_APP + "    init { AxeptioSDK.initialize(this) { } }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_bodiless_fun_does_not_take_a_secondary_constructor(self):
        app = self.KT_ABSTRACT_APP + "    constructor(x: Int) : this() { AxeptioSDK.initialize(this) { } }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_bodiless_fun_does_not_take_any_other_block_opener(self):
        for opener in ("companion object {", "object Holder {", "class Inner {", "private val x = object : Any() {"):
            with self.subTest(opener=opener):
                app = self.KT_ABSTRACT_APP + "    " + opener + "\n        init { AxeptioSDK.initialize(app) { } }\n    }\n}\n"
                self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_chained_receiver_of_other_type_is_a_finding(self):
        for member, call in (("    @Inject lateinit var ads: AdsManager\n", "this.ads.init(this)"),
                             ("    @Inject lateinit var ads: AdsManager\n", "ads?.init(this)"),
                             ("    @Inject lateinit var ads: AdsManager\n", "ads!!.init(this)"),
                             ("", "it.helper.init(this)"), ("", "super.helper.init(this)")):
            with self.subTest(call=call):
                app = self.kt_app(member, "        " + call + "\n")
                self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}),
                                 "finding:app/src/ConsentManager.kt")

    def test_this_or_safe_call_on_typed_receiver_passes(self):
        for call in ("this.consentManager.init(this)", "consentManager?.init(this)", "consentManager!!.init(this)"):
            with self.subTest(call=call):
                app = self.kt_app("    @Inject lateinit var consentManager: ConsentManager\n", "        " + call + "\n")
                self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}), "pass")

    def test_on_create_overload_is_not_the_lifecycle_seed(self):
        app = (self.README_APP + "    }\n    fun onCreate(reason: String) {\n        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")
        java = (self.JAVA_APP_CALLS + "    }\n    public void onCreate(String reason) {\n        AxeptioSDK.initialize(this, options);\n"
                "    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": java}), "finding:app/src/App.java")

    def test_overload_with_other_arity_is_not_reached(self):
        app = (self.README_APP + "        setup()\n    }\n    private fun setup() { }\n    private fun setup(n: Int) {\n        "
               + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")
        java = (self.JAVA_APP_CALLS + "        setup();\n    }\n    private void setup() { }\n    private void setup(int n) {\n"
                "        AxeptioSDK.initialize(this, options);\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": java}), "finding:app/src/App.java")

    def test_call_matching_overload_arity_passes(self):
        for decl, call in (("private fun setup(n: Int, m: Map<String, Int> = emptyMap())", "setup(1)"),
                           ("private fun setup(vararg names: String)", "setup(\"a\", \"b\")"),
                           ("private fun setup(onDone: () -> Unit)", "setup { }"),
                           ("private fun setup(n: Int, onDone: () -> Unit)", "setup(1) { }"),
                           ("private fun setup(onDone: () -> Unit, n: Int)", "setup({ }, 1)")):
            with self.subTest(decl=decl):
                app = (self.README_APP + "        " + call + "\n    }\n    " + decl + " {\n        " + self.KT_INIT
                       + "\n    }\n    private fun setup(a: Int, b: Int, c: Int, d: Int, e: Int) { }\n}\n")
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_local_expression_fun_does_not_take_the_next_block(self):
        app = self.README_APP + '        fun tag() = "App"\n        if (ready) { setup() }\n    }\n' + self.KT_SETUP
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_bodiless_member_of_nested_class_is_closed_with_its_class(self):
        app = (self.README_APP + "        x()\n    }\n    abstract class Inner {\n        abstract fun setup()\n    }\n"
               "    private fun x() {\n        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_java_loop_block_in_instance_initializer_is_not_a_method(self):
        app = (self.JAVA_APP_CALLS + "        while (busy) step();\n    }\n"
               "    { if (debug) log(); else while (busy) { AxeptioSDK.initialize(this, options); } }\n}\n")
        self.assertEqual(self.and02({"app/src/App.java": app}), "finding:app/src/App.java")

    def test_val_inside_default_lambda_keeps_fun_open(self):
        app = (self.README_APP + "        setup()\n    }\n    private fun setup(onDone: () -> Unit = { val y = 1 }) {\n"
               "        " + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    KT_TOP_SETUP = "fun setup() {\n    AxeptioSDK.initialize(app) { token = BuildConfig.T }\n}\n"

    def test_receiver_call_does_not_reach_top_level_fun(self):
        for call in ("this.setup()", "super.setup()"):
            with self.subTest(call=call):
                app = self.README_APP + "        " + call + "\n    }\n}\n" + self.KT_TOP_SETUP
                self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")
                self.assertEqual(self.and02({"app/src/App.kt": self.README_APP + "        " + call + "\n    }\n}\n",
                                             "app/src/Setup.kt": "import io.axeptio.sdk.AxeptioSDK\n" + self.KT_TOP_SETUP}),
                                 "finding:app/src/Setup.kt")

    def test_generic_call_argument_counts_once(self):
        app = (self.README_APP + "        setup(mapOf<String, Int>())\n    }\n    private fun setup(value: Any) {\n        "
               + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_relational_call_arguments_count_twice(self):
        app = (self.README_APP + "        setup(a < b, c > d)\n    }\n    private fun setup(x: Boolean, y: Boolean) {\n        "
               + self.KT_INIT + "\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_inline_lambda_in_on_create_passes(self):
        for call in ("Handler(mainLooper).post { setup() }", "run { setup() }", "with(this) { setup() }"):
            with self.subTest(call=call):
                app = self.README_APP + "        " + call + "\n    }\n" + self.KT_SETUP
                self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_bodiless_fun_does_not_take_a_lambda_property(self):
        app = self.KT_ABSTRACT_APP + "    private val start = { AxeptioSDK.initialize(this) { } }\n}\n"
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_unqualified_call_in_scope_function_lambda_reaches_member_in_other_file(self):
        for members, body in (("", "        ConsentManager().apply { init(this@App) }\n"),
                              ("    @Inject lateinit var consent: ConsentManager\n", "        with(consent) { init(this@App) }\n"),
                              ("    @Inject lateinit var consent: ConsentManager\n", "        consent.run { init(this@App) }\n")):
            with self.subTest(body=body):
                app = self.kt_app(members, body)
                self.assertEqual(self.and02({"app/src/App.kt": app, "app/src/ConsentManager.kt": self.KT_MANAGER}), "pass")

    def test_and02_revision_is_bumped(self):
        self.assertEqual(audit.REVISION.get("AND-02"), 2)

    def test_expression_body_fun_above_on_create_is_skipped(self):
        app = (self.README_APP.replace("class App : Application() {\n", "class App : Application() {\n    fun tag() = \"App\"\n")
               + "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "pass")

    def test_initialize_in_activity_on_create_is_a_finding(self):
        self.assertEqual(self.and02({
            "app/src/App.kt": self.README_APP + "    }\n}\n",
            "app/src/MainActivity.kt": ("import io.axeptio.sdk.AxeptioSDK\nclass MainActivity : AppCompatActivity() {\n"
                                        "    override fun onCreate(b: Bundle?) {\n        super.onCreate(b)\n"
                                        "        AxeptioSDK.initialize(application) { token = BuildConfig.T }\n    }\n}\n"),
        }), "finding:app/src/MainActivity.kt")

    def test_initialize_after_listener_in_uncalled_function_is_a_finding(self):
        app = (self.README_APP + "    }\n    fun later() {\n        AxeptioSDK.setEventListener(object : AxeptioEventListener {\n"
               "            override fun onError(error: AxeptioError) { }\n        })\n"
               "        AxeptioSDK.initialize(this) { token = BuildConfig.T }\n    }\n}\n")
        self.assertEqual(self.and02({"app/src/App.kt": app}), "finding:app/src/App.kt")

    def test_consent_gate_in_another_file_does_not_pass(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/Main.kt": "import io.axeptio.sdk.AxeptioSDK\nfun open(a: Activity) = AxeptioSDK.showConsentFlow(a)\n",
            "app/src/Other.kt": "fun watch() = repeatOnLifecycle(STARTED) { AxeptioSDK.consentStatusFlow.collect { } }\n",
        })
        self.assertEqual(got["AND-03"], "finding:app/src/Main.kt")

    def test_gcm_needs_all_four_denied_defaults(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE + 'dependencies { implementation("com.google.firebase:firebase-analytics:22.1.0") }\n',
            "app/src/main/AndroidManifest.xml": '<meta-data android:name="google_analytics_default_allow_analytics_storage" android:value="false" />\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nfun onGoogleConsentModeUpdate(c: Any) { Firebase.analytics.setConsent(m) }\n",
        })
        self.assertEqual(got["AND-07"], "finding:app/src/App.kt")

    def test_att_key_only_in_project_metadata_does_not_pass(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}',
            "App.xcodeproj/project.pbxproj": "/* NSUserTrackingUsageDescription mentioned in a comment */\n",
            "App/Info.plist": "<plist><dict>\n</dict></plist>\n",
            "App/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["IOS-05"], "finding:App/Info.plist")

    def test_multiline_initialize_permissions_need_usage_keys(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}',
            "App/Info.plist": "<plist><dict>\n<key>NSUserTrackingUsageDescription</key><string>x</string>\n</dict></plist>\n",
            "App/A.swift": "import AxeptioSDK\nawait Axeptio.shared.initialize(\n    with: config,\n    permissions: [.camera],\n    onConsentsUpdated: nil\n)\n",
        })
        self.assertEqual(got["IOS-05"], "finding:App/Info.plist")

    def test_bearer_literal_in_a_log_is_masked(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {
                "app/build.gradle.kts": self.GRADLE,
                "app/src/App.kt": 'import io.axeptio.sdk.AxeptioSDK\nLog.d("auth", "bearer Zq9xLiveSecret77")\n',
            })
            text = json.dumps(audit.scan(d, LATEST))
        self.assertNotIn("Zq9xLiveSecret77", text)

    def test_show_without_should_display_gate_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/Main.kt": ("import io.axeptio.sdk.AxeptioSDK\nfun f() = repeatOnLifecycle(STARTED) { AxeptioSDK.consentStatusFlow.collect { } }\n"
                                "fun g(a: Activity) = AxeptioSDK.showConsentFlow(a)\n"),
        })
        self.assertEqual(got["AND-03"], "finding:app/src/Main.kt")

    def test_manifest_attribute_order_does_not_matter(self):
        meta = "".join(f'<meta-data android:value="false" android:name="google_analytics_default_allow_{k}" />\n'
                       for k in ("analytics_storage", "ad_storage", "ad_user_data", "ad_personalization_signals"))
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE + 'dependencies { implementation("com.google.firebase:firebase-analytics:22.1.0") }\n',
            "app/src/main/AndroidManifest.xml": meta,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\noverride fun onGoogleConsentModeUpdate(c: GoogleConsentV2) {\n    Firebase.analytics.setConsent(m)\n}\n",
        })
        self.assertEqual(got["AND-07"], "pass")

    def test_set_consent_must_be_in_the_callback(self):
        meta = "".join(f'<meta-data android:name="google_analytics_default_allow_{k}" android:value="false" />\n'
                       for k in ("analytics_storage", "ad_storage", "ad_user_data", "ad_personalization_signals"))
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE + 'dependencies { implementation("com.google.firebase:firebase-analytics:22.1.0") }\n',
            "app/src/main/AndroidManifest.xml": meta,
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\noverride fun onGoogleConsentModeUpdate(c: GoogleConsentV2) {}\n",
            "app/src/Other.kt": "fun x() = Firebase.analytics.setConsent(m)\n",
        })
        self.assertEqual(got["AND-07"], "finding:app/src/App.kt")

    def test_ios_helper_in_main_file_not_called_at_launch(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}',
            "App/MyApp.swift": ("import AxeptioSDK\n@main\nstruct MyApp: App {\n    var body: some Scene { WindowGroup { V() } }\n}\n"
                                "func startLater() {\n    Task { await Axeptio.shared.initialize(with: c) }\n}\n"),
        })
        self.assertEqual(got["IOS-02"], "finding:App/MyApp.swift")

    def test_config_fetch_failed_without_shutdown_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/Main.kt": "import io.axeptio.sdk.AxeptioSDK\nwhen (s) {\n    is ConsentStatus.ConfigFetchFailed -> Unit\n}\n",
        })
        self.assertEqual(got["AND-05"], "finding:app/src/Main.kt")

    # MSK-546: AND-05 checks the retry policy of native-android#retry-after-configfetchfailed.
    RETRY = {
        "gate": "        if (error !is AxeptioError.Network) return\n",
        "limit": "        if (attempts >= maxAttempts) return\n",
        "backoff": "            delay(backoffMs[attempts - 1])\n",
        "online": "            awaitValidatedNetwork()\n",
    }

    def retry_starter(self, drop=()):
        parts = {k: ("" if k in drop else v) for k, v in self.RETRY.items()}
        return ("import io.axeptio.sdk.AxeptioSDK\nimport io.axeptio.sdk.model.AxeptioError\n"
                "class AxeptioStarter(private val app: Application) {\n"
                "    private val maxAttempts = 3\n    private val backoffMs = listOf(2_000L, 4_000L, 8_000L)\n"
                "    private var attempts = 0\n    private var lastError: AxeptioError? = null\n"
                "    fun start() {\n        AxeptioSDK.consentStatusFlow.onEach { status ->\n"
                "            when (status) {\n                is ConsentStatus.Ready -> attempts = 0\n"
                "                ConsentStatus.ConfigFetchFailed -> {\n                    retryIfAllowed()\n"
                "                }\n                else -> Unit\n            }\n        }.launchIn(scope)\n    }\n"
                "    private fun retryIfAllowed() {\n        val error = lastError ?: return\n"
                + parts["gate"] + parts["limit"] +
                "        attempts++\n        scope.launch {\n" + parts["online"] + parts["backoff"] +
                "            AxeptioSDK.shutdown()\n" + self.SYNC + "            initializeSdk()\n        }\n    }\n"
                "    private fun initializeSdk() {\n        lastError = null\n"
                "        AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n    }\n"
                + self.AWAIT_NETWORK + "}\n")

    # The guide's sync: after shutdown(), wait until the collector sees NotInitialized, then initialize().
    SYNC = "            seen.first { it == ConsentStatus.NotInitialized }\n"

    # The guide's wait: return when validated, else suspend until a network callback reports validation.
    AWAIT_NETWORK = (
        "    private suspend fun awaitValidatedNetwork() {\n"
        "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
        "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) return\n"
        "        suspendCancellableCoroutine<Unit> { cont ->\n"
        "            val callback = object : ConnectivityManager.NetworkCallback() {\n"
        "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
        "                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && cont.isActive) {\n"
        "                        cm.unregisterNetworkCallback(this)\n                        cont.resume(Unit)\n"
        "                    }\n                }\n            }\n"
        "            cm.registerDefaultNetworkCallback(callback)\n        }\n    }\n")

    def test_config_fetch_failed_retry_following_the_guide_passes(self):
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": self.retry_starter()})
        self.assertEqual(got["AND-05"], "pass")

    def test_config_fetch_failed_retry_looping_on_invalid_auth_token_is_a_finding(self):
        # No AxeptioError.Network gate and no counter: on a bad token (HTTP 401) the retry loops forever.
        with tempfile.TemporaryDirectory() as d:
            write(d, {"app/build.gradle.kts": self.GRADLE, "app/src/Main.kt": (
                "import io.axeptio.sdk.AxeptioSDK\nAxeptioSDK.consentStatusFlow.collect { s ->\n"
                "    if (s is ConsentStatus.ConfigFetchFailed) {\n        delay(2_000L)\n"
                "        AxeptioSDK.shutdown()\n        AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n"
                "    }\n}\n")})
            rows = [r for r in audit.scan(d, LATEST)["results"] if r["id"] == "AND-05"]
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/Main.kt")])
        self.assertIn("AxeptioError.Network", rows[0]["evidence"])
        self.assertIn("attempt limit", rows[0]["evidence"])

    def test_config_fetch_failed_retry_missing_one_policy_step_is_a_finding(self):
        for step in self.RETRY:
            with self.subTest(missing=step):
                got = self.scan({"app/build.gradle.kts": self.GRADLE,
                                 "app/src/AxeptioStarter.kt": self.retry_starter(drop={step})})
                self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_policy_step_in_a_comment_or_string_does_not_count(self):
        # The retry policy must be code: a commented-out gate or a log message naming it is not one.
        for step, fake in (("gate", "        // if (error !is AxeptioError.Network) return\n"),
                           ("online", '            Log.d("t", "wait for NET_CAPABILITY_VALIDATED")\n')):
            with self.subTest(step=step):
                text = self.retry_starter(drop={step}).replace("        attempts++\n", "        attempts++\n" + fake, 1)
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
                self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_retry_through_an_expression_body_helper_passes(self):
        text = self.retry_starter().replace(
            "    private fun initializeSdk() {\n        lastError = null\n"
            "        AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n    }\n",
            "    private fun initializeSdk() = AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n")
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
        self.assertEqual(got["AND-05"], "pass")

    # MSK-546 review (#12, thread 4912160394/4912160637): a one-shot capability check returns while
    # offline; the guide requires waiting until the network is validated.
    def test_config_fetch_failed_retry_with_a_one_shot_network_check_is_a_finding(self):
        one_shot = ("    private suspend fun awaitValidatedNetwork() {\n"
                    "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                    "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true) return\n"
                    "    }\n")
        text = self.retry_starter().replace(self.AWAIT_NETWORK, one_shot)
        with tempfile.TemporaryDirectory() as d:
            write(d, {"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
            rows = [r for r in audit.scan(d, LATEST)["results"] if r["id"] == "AND-05"]
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/AxeptioStarter.kt")])
        self.assertIn("one-shot", rows[0]["evidence"])

    def test_config_fetch_failed_retry_polling_until_validated_passes(self):
        polling = ("    private suspend fun awaitValidatedNetwork() {\n"
                   "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                   "        while (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true) delay(1_000)\n"
                   "    }\n")
        text = self.retry_starter().replace(self.AWAIT_NETWORK, polling)
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
        self.assertEqual(got["AND-05"], "pass")

    # MSK-546 review (#12, thread 4912160471): a same-named helper in another file must not lend its policy.
    def test_config_fetch_failed_policy_of_a_same_named_helper_in_another_file_does_not_count(self):
        bare = ("import io.axeptio.sdk.AxeptioSDK\nclass Main(private val app: Application) {\n"
                "    fun start() {\n        AxeptioSDK.consentStatusFlow.onEach { status ->\n"
                "            if (status is ConsentStatus.ConfigFetchFailed) retryIfAllowed()\n"
                "        }.launchIn(scope)\n    }\n"
                "    private fun retryIfAllowed() {\n        AxeptioSDK.shutdown()\n"
                "        AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n    }\n}\n")
        other = self.retry_starter().replace("ConsentStatus.ConfigFetchFailed", "ConsentStatus.NotInitialized")
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/Main.kt": bare,
                         "app/src/other/AxeptioStarter.kt": other})
        self.assertEqual(got["AND-05"], "finding:app/src/Main.kt")

    # MSK-546 review (#12, thread 4912160520): trailing-lambda and generic calls reach the helper too.
    def test_config_fetch_failed_retry_through_a_trailing_lambda_or_generic_call_passes(self):
        for call, decl in (("retryIfAllowed { Log.w(\"Axeptio\", \"gave up\") }", "retryIfAllowed(onGiveUp: () -> Unit = {})"),
                           ("retryIfAllowed<AxeptioError>()", "<T> retryIfAllowed()")):
            with self.subTest(call=call):
                text = (self.retry_starter()
                        .replace("                    retryIfAllowed()\n", f"                    {call}\n")
                        .replace("    private fun retryIfAllowed() {", f"    private fun {decl} {{"))
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
                self.assertEqual(got["AND-05"], "pass")

    # MSK-546 review (#12, thread 4912160566): initialize() before shutdown() throws SdkAlreadyInitializedException.
    def test_config_fetch_failed_retry_initializing_before_shutdown_is_a_finding(self):
        text = self.retry_starter().replace("            AxeptioSDK.shutdown()\n" + self.SYNC + "            initializeSdk()\n",
                                            "            initializeSdk()\n" + self.SYNC + "            AxeptioSDK.shutdown()\n")
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
        self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    # MSK-546 review round 2 (#12 at 2b38557).
    NAIVE = ("                ConsentStatus.ConfigFetchFailed -> {\n"
             "                    AxeptioSDK.shutdown()\n"
             "                    AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n"
             "                }\n")

    def and05_rows(self, files):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"app/build.gradle.kts": self.GRADLE, **files})
            return [r for r in audit.scan(d, LATEST)["results"] if r["id"] == "AND-05"]

    # Thread 4912417531 / 4912376325: every handler counts, each scoped to its own branch.
    def test_config_fetch_failed_naive_handler_next_to_a_compliant_one_is_a_finding(self):
        naive = ("import io.axeptio.sdk.AxeptioSDK\nclass Other(private val app: Application) {\n"
                 "    fun watch() {\n        AxeptioSDK.consentStatusFlow.onEach { status ->\n"
                 "            when (status) {\n" + self.NAIVE + "                else -> Unit\n"
                 "            }\n        }.launchIn(scope)\n    }\n}\n")
        rows = self.and05_rows({"app/src/AxeptioStarter.kt": self.retry_starter(), "app/src/Other.kt": naive})
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/Other.kt")])

    def test_config_fetch_failed_policy_in_a_sibling_branch_does_not_count(self):
        for name, branch in (("naive block", self.NAIVE),
                             ("empty block", "                ConsentStatus.ConfigFetchFailed -> {\n                }\n")):
            with self.subTest(name):
                text = self.retry_starter().replace(
                    "                ConsentStatus.ConfigFetchFailed -> {\n                    retryIfAllowed()\n                }\n",
                    branch + "                is ConsentStatus.NotInitialized -> retryIfAllowed()\n")
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
                self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    # Thread 4912417542 / 4912376381: each rule matches the guide's structure, not a token.
    RULE_CASES = (
        ("gate", "        if (error is AxeptioError.Network) return\n", "finding"),
        ("gate", '        if (error is AxeptioError.Network) Log.d("t", "network")\n', "finding"),
        ("gate", '        if (error !is AxeptioError.Network) Log.w("t", "not network")\n', "finding"),
        ("gate", "        if (error !is AxeptioError.Network) return\n", "pass"),
        ("gate", "        if (error !is AxeptioError.Network) return@retryIfAllowed\n", "pass"),
        ("limit", '        if (attempts > 0) Log.d("t", "retry")\n', "finding"),
        ("limit", "        val s: RetryState<Int>? = null\n", "finding"),
        ("limit", "        if (attempts < maxAttempts) attempts = 0\n", "finding"),
        ("limit", "        if (attempts < maxAttempts) return\n", "finding"),
        ("limit", "        if (maxAttempts > attempts) return\n", "finding"),
        ("limit", "        if (attempts >= maxAttempts) return\n", "pass"),
        ("limit", "        if (attempts > maxAttempts) return\n", "pass"),
        ("limit", "        if (attempts == maxAttempts) return\n", "pass"),
        ("limit", "        if (retryCount.get() >= MAX) return\n", "pass"),
        ("limit", "        if (MAX_ATTEMPTS <= attempts) return\n", "pass"),
        ("limit", "        if (3 <= attempts) return\n", "pass"),
    )

    def test_config_fetch_failed_policy_rules_table(self):
        for step, code, want in self.RULE_CASES:
            with self.subTest(step=step, code=code.strip()):
                text = self.retry_starter().replace(self.RETRY[step], code)
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"]
                self.assertEqual(got, "pass" if want == "pass" else "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_shutdown_of_another_object_is_a_finding(self):
        text = self.retry_starter().replace("            AxeptioSDK.shutdown()\n", "            executor.shutdown()\n")
        self.assertEqual(self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"],
                         "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_policy_after_the_retry_does_not_count(self):
        # The gate and the cap must stop the retry, so they come before AxeptioSDK.shutdown().
        text = self.retry_starter()
        text = text.replace(self.RETRY["gate"], "", 1).replace(
            "            initializeSdk()\n        }\n", "            initializeSdk()\n        }\n" + self.RETRY["gate"], 1)
        self.assertEqual(self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"],
                         "finding:app/src/AxeptioStarter.kt")

    # Thread 4912376433: the guide waits for NotInitialized between shutdown() and initialize().
    def test_config_fetch_failed_retry_without_not_initialized_sync_is_a_finding(self):
        rows = self.and05_rows({"app/src/AxeptioStarter.kt": self.retry_starter().replace(self.SYNC, "")})
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/AxeptioStarter.kt")])
        self.assertIn("NotInitialized", rows[0]["evidence"])

    # Thread 4912376502: a loop condition over several lines is still a wait.
    def test_config_fetch_failed_retry_polling_over_several_lines_passes(self):
        polling = ("    private suspend fun awaitValidatedNetwork() {\n"
                   "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                   "        while (\n            cm.getNetworkCapabilities(cm.activeNetwork)\n"
                   "                ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true\n"
                   "        ) {\n            delay(1_000)\n        }\n    }\n")
        text = self.retry_starter().replace(self.AWAIT_NETWORK, polling)
        self.assertEqual(self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"], "pass")

    # Thread 4912417555: comments and strings never count, in Java or in the handler itself.
    FAKE_POLICY = ("// if (e !is AxeptioError.Network) return; if (attempts >= MAX) return; delay(1);"
                   " NET_CAPABILITY_VALIDATED registerDefaultNetworkCallback( NotInitialized\n")

    def test_config_fetch_failed_java_policy_in_a_comment_does_not_count(self):
        java = ("import io.axeptio.sdk.AxeptioSDK;\nclass Main {\n    void onStatus(ConsentStatus s) {\n"
                "        if (s instanceof ConsentStatus.ConfigFetchFailed) {\n            " + self.FAKE_POLICY +
                "            AxeptioSDK.shutdown();\n            // NotInitialized\n"
                "            AxeptioSDK.initialize(app, config);\n        }\n    }\n}\n")
        rows = self.and05_rows({"app/src/Main.java": java})
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/Main.java")])

    def test_config_fetch_failed_policy_faked_in_the_handler_does_not_count(self):
        for step, fake in (("gate", "                    // if (error !is AxeptioError.Network) return\n"),
                           ("limit", '                    Log.d("t", "if (attempts >= maxAttempts) return")\n')):
            with self.subTest(step=step):
                text = self.retry_starter(drop={step}).replace(
                    "                ConsentStatus.ConfigFetchFailed -> {\n",
                    "                ConsentStatus.ConfigFetchFailed -> {\n" + fake, 1)
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
                self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_named_only_in_a_comment_is_no_handler(self):
        text = self.retry_starter().replace(
            "                ConsentStatus.ConfigFetchFailed -> {\n                    retryIfAllowed()\n                }\n", "").replace(
            "    fun start() {\n", "    fun start() {\n        // ConfigFetchFailed: retried below\n        retryIfAllowed()\n", 1)
        rows = self.and05_rows({"app/src/AxeptioStarter.kt": text})
        self.assertEqual([r["outcome"] for r in rows], ["finding"])

    def test_config_fetch_failed_expression_handler_ends_with_its_statement(self):
        # A one-line branch or `if` body runs only its own statement: not the next branch, not the `else`.
        restart = ("    private fun restartNaive() {\n        AxeptioSDK.shutdown()\n"
                   "        AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n    }\n")
        handler = "                ConsentStatus.ConfigFetchFailed -> {\n                    retryIfAllowed()\n                }\n"
        for name, code in (("when branch log", '                ConsentStatus.ConfigFetchFailed -> Log.w("t", "failed")\n'
                                               "                is ConsentStatus.NotInitialized -> retryIfAllowed()\n"),
                           ("if else log", '                else -> if (status is ConsentStatus.ConfigFetchFailed) Log.w("t", "failed")'
                                           " else retryIfAllowed()\n"),
                           ("when branch", "                ConsentStatus.ConfigFetchFailed -> restartNaive()\n"
                                           "                is ConsentStatus.NotInitialized -> retryIfAllowed()\n"),
                           ("if else", "                else -> if (status is ConsentStatus.ConfigFetchFailed) restartNaive()"
                                       " else retryIfAllowed()\n")):
            with self.subTest(name):
                text = self.retry_starter().replace(handler, code).replace("    private fun initializeSdk()", restart + "    private fun initializeSdk()")
                if name.startswith("if else"):
                    text = text.replace("                else -> Unit\n", "")
                got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})
                self.assertEqual(got["AND-05"], "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_import_is_not_a_handler(self):
        text = self.retry_starter().replace("import io.axeptio.sdk.AxeptioSDK\n",
                                            "import io.axeptio.sdk.AxeptioSDK\nimport io.axeptio.sdk.model.ConsentStatus.ConfigFetchFailed\n", 1)
        self.assertEqual(self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"], "pass")

    # MSK-546 review round 3 (#12 at 0d9dc5f, review 6331392844).
    HANDLER = ("            when (status) {\n                is ConsentStatus.Ready -> attempts = 0\n"
               "                ConsentStatus.ConfigFetchFailed -> {\n                    retryIfAllowed()\n"
               "                }\n                else -> Unit\n            }\n")

    def and05(self, text):
        return self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/AxeptioStarter.kt": text})["AND-05"]

    # Point 1: guards that each kill a mutation the suite let through.
    def test_config_fetch_failed_one_line_braced_when_branch_ends_at_its_brace(self):
        # `depth < 0`: the branch ends at the `}` of its `when`, not at the end of the file.
        text = self.retry_starter().replace(
            self.HANDLER, '            when (status) { ConsentStatus.ConfigFetchFailed -> Log.w("t", "x") }\n')
        self.assertEqual(self.and05(text), "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_mention_after_an_if_does_not_borrow_its_body(self):
        # `close > end`: an `if` that closes before the mention is not its test.
        text = self.retry_starter().replace(
            self.HANDLER, "            if (status is ConsentStatus.Ready) retryIfAllowed()\n"
                          "            val failed = status is ConsentStatus.ConfigFetchFailed\n")
        self.assertEqual(self.and05(text), "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_loop_not_on_the_validated_state_is_no_wait(self):
        wait = ("    private suspend fun awaitValidatedNetwork() {\n"
                "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true) return\n"
                "        while (true) {\n            delay(1_000)\n            break\n        }\n    }\n")
        self.assertEqual(self.and05(self.retry_starter().replace(self.AWAIT_NETWORK, wait)),
                         "finding:app/src/AxeptioStarter.kt")

    # MSK-593 (#6, thread 4961288975): registering a callback is no wait; its handler must read the
    # validated capability before it resumes the retry.
    def callback_wait(self, handler):
        return ("    private suspend fun awaitValidatedNetwork() {\n"
                "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) return\n"
                "        suspendCancellableCoroutine<Unit> { cont ->\n"
                "            val callback = object : ConnectivityManager.NetworkCallback() {\n"
                + handler +
                "            }\n"
                "            cm.registerDefaultNetworkCallback(callback)\n        }\n    }\n")

    def test_config_fetch_failed_unrelated_callback_with_a_one_shot_check_is_a_finding(self):
        on_lost = ("                override fun onLost(network: Network) {\n"
                   "                    Log.d(\"net\", \"lost\")\n                }\n")
        rows = self.and05_rows({"app/src/AxeptioStarter.kt":
                                self.retry_starter().replace(self.AWAIT_NETWORK, self.callback_wait(on_lost))})
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/AxeptioStarter.kt")])
        self.assertIn("one-shot", rows[0]["evidence"])

    def test_config_fetch_failed_callback_resuming_before_validation_is_a_finding(self):
        for name, handler in (
            ("resumes on any network", "                override fun onAvailable(network: Network) {\n"
                                       "                    cont.resume(Unit)\n                }\n"),
            ("reads after resuming", "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
                                     "                    cont.resume(Unit)\n"
                                     "                    Log.d(\"net\", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED).toString())\n"
                                     "                }\n"),
            ("never resumes", "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
                              "                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) Log.d(\"net\", \"ok\")\n"
                              "                }\n"),
        ):
            with self.subTest(name):
                text = self.retry_starter().replace(self.AWAIT_NETWORK, self.callback_wait(handler))
                self.assertEqual(self.and05(text), "finding:app/src/AxeptioStarter.kt")

    # MSK-593 review (#19, thread 4963279125): the validating handler must belong to the registered callback.
    def test_config_fetch_failed_validating_callback_that_is_not_registered_is_a_finding(self):
        wait = ("    private suspend fun awaitValidatedNetwork() {\n"
                "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) return\n"
                "        suspendCancellableCoroutine<Unit> { cont ->\n"
                "            val unused = object : ConnectivityManager.NetworkCallback() {\n"
                "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
                "                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) cont.resume(Unit)\n"
                "                }\n            }\n"
                "            val callback = object : ConnectivityManager.NetworkCallback() {\n"
                "                override fun onLost(network: Network) {\n                    Log.d(\"net\", \"lost\")\n                }\n"
                "            }\n"
                "            cm.registerDefaultNetworkCallback(callback)\n        }\n    }\n")
        self.assertEqual(self.and05(self.retry_starter().replace(self.AWAIT_NETWORK, wait)),
                         "finding:app/src/AxeptioStarter.kt")

    # MSK-593 review (#19, thread 4963389471): the registered variable is the nearest object assigned
    # before the registration in a scope that encloses it.
    VALIDATING = ("object : ConnectivityManager.NetworkCallback() {\n"
                  "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
                  "                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) cont.resume(Unit)\n"
                  "                }\n            }\n")
    LOST_ONLY = ("object : ConnectivityManager.NetworkCallback() {\n"
                 "                override fun onLost(network: Network) {\n                    Log.d(\"net\", \"lost\")\n"
                 "                }\n            }\n")
    SCOPE_CASES = (
        ("assigned in a closed block", "            run {\n            val callback = " + VALIDATING + "            }\n"
                                       "            cm.registerDefaultNetworkCallback(callback)\n"),
        ("assigned after the registration", "            val callback = " + LOST_ONLY
                                            + "            cm.registerDefaultNetworkCallback(callback)\n"
                                            "            run {\n            val callback = " + VALIDATING + "            }\n"),
        ("shadowed before the registration", "            val callback = " + VALIDATING + "            run {\n"
                                             "            val callback = " + LOST_ONLY
                                             + "            cm.registerDefaultNetworkCallback(callback)\n            }\n"),
        # MSK-593 review (#19, review 6392964813): a reassignment replaces the object before the registration.
        ("reassigned to another value", "            var callback: ConnectivityManager.NetworkCallback = " + VALIDATING
                                        + "            callback = lostOnly\n"
                                        "            cm.registerDefaultNetworkCallback(callback)\n"),
        ("reassigned to another object", "            var callback: ConnectivityManager.NetworkCallback = " + VALIDATING
                                         + "            callback = " + LOST_ONLY
                                         + "            cm.registerDefaultNetworkCallback(callback)\n"),
    )

    def test_config_fetch_failed_registered_callback_resolves_in_scope(self):
        for name, body in self.SCOPE_CASES:
            with self.subTest(name):
                wait = ("    private suspend fun awaitValidatedNetwork() {\n"
                        "        val cm = app.getSystemService(ConnectivityManager::class.java)\n"
                        "        if (cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) return\n"
                        "        suspendCancellableCoroutine<Unit> { cont ->\n" + body + "        }\n    }\n")
                self.assertEqual(self.and05(self.retry_starter().replace(self.AWAIT_NETWORK, wait)),
                                 "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_callback_object_passed_inline_passes(self):
        wait = self.AWAIT_NETWORK.replace("            val callback = object", "            cm.registerDefaultNetworkCallback(object")
        wait = wait.replace("            }\n            cm.registerDefaultNetworkCallback(callback)\n", "            })\n")
        self.assertEqual(self.and05(self.retry_starter().replace(self.AWAIT_NETWORK, wait)), "pass")

    # MSK-593 review (#19, thread 4963279216): the validated read must guard the resume, not only precede it.
    CAPS = "                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
    VALID = "caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)"
    GUARD_CASES = (
        ("read, then resume anyway", "                    val ok = " + VALID + "\n                    cont.resume(Unit)\n", "finding"),
        ("negated guard", "                    if (!" + VALID + ") cont.resume(Unit)\n", "finding"),
        ("compared to false", "                    if (" + VALID + " == false) cont.resume(Unit)\n", "finding"),
        ("either condition", "                    if (" + VALID + " || cont.isActive) cont.resume(Unit)\n", "finding"),
        ("log on unvalidated, then resume", "                    if (!" + VALID + ") Log.d(\"net\", \"no\")\n                    cont.resume(Unit)\n", "finding"),
        ("exit unless both", "                    if (!" + VALID + " && cont.isActive) return\n                    cont.resume(Unit)\n", "finding"),
        ("early exit when unvalidated", "                    if (!" + VALID + ") return\n                    cont.resume(Unit)\n", "pass"),
        ("early exit when not true", "                    if (" + VALID + " != true || !cont.isActive) return\n                    cont.resume(Unit)\n", "pass"),
        ("guarded block", "                    if (" + VALID + " && cont.isActive) {\n                        cont.resume(Unit)\n                    }\n", "pass"),
        ("compared to true", "                    if (" + VALID + " == true) cont.resume(Unit)\n", "pass"),
    )

    def test_config_fetch_failed_resume_guarded_by_the_validated_read(self):
        for name, body, want in self.GUARD_CASES:
            with self.subTest(name):
                handler = self.CAPS + body + "                }\n"
                got = self.and05(self.retry_starter().replace(self.AWAIT_NETWORK, self.callback_wait(handler)))
                self.assertEqual(got, "pass" if want == "pass" else "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_callback_reading_validated_through_a_helper_passes(self):
        handler = ("                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {\n"
                   "                    if (caps.isValidated() && cont.isActive) cont.resume(Unit)\n                }\n")
        text = self.retry_starter().replace(self.AWAIT_NETWORK, self.callback_wait(handler)
                                            + "    private fun NetworkCapabilities?.isValidated() =\n"
                                              "        this?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true\n")
        self.assertEqual(self.and05(text), "pass")

    def test_config_fetch_failed_not_initialized_wait_after_initialize_is_a_finding(self):
        text = self.retry_starter().replace(
            "            AxeptioSDK.shutdown()\n" + self.SYNC + "            initializeSdk()\n",
            "            AxeptioSDK.shutdown()\n            initializeSdk()\n" + self.SYNC)
        rows = self.and05_rows({"app/src/AxeptioStarter.kt": text})
        self.assertEqual([(r["outcome"], r["file"]) for r in rows], [("finding", "app/src/AxeptioStarter.kt")])
        self.assertIn("NotInitialized", rows[0]["evidence"])

    # Point 2: a call resolves only to a function of its own file.
    def test_config_fetch_failed_helper_of_another_file_does_not_lend_its_policy(self):
        handler = ("import io.axeptio.sdk.AxeptioSDK\nclass Main(private val app: Application) {\n"
                   "    fun start() {\n        AxeptioSDK.consentStatusFlow.onEach { status ->\n"
                   "            if (status is ConsentStatus.ConfigFetchFailed) {\n                uploader.guard()\n"
                   "                AxeptioSDK.shutdown()\n                seen.first { it == ConsentStatus.NotInitialized }\n"
                   "                AxeptioSDK.initialize(app) { token = BuildConfig.AXEPTIO_TOKEN }\n"
                   "            }\n        }.launchIn(scope)\n    }\n}\n")
        uploader = ("class Uploader(private val app: Application) {\n    private var attempts = 0\n"
                    "    suspend fun guard() {\n" + self.RETRY["gate"] + self.RETRY["limit"] +
                    "        awaitValidatedNetwork()\n        delay(2_000L)\n    }\n" + self.AWAIT_NETWORK + "}\n")
        got = self.scan({"app/build.gradle.kts": self.GRADLE, "app/src/Main.kt": handler,
                         "app/src/upload/Uploader.kt": uploader})
        self.assertEqual(got["AND-05"], "finding:app/src/Main.kt")

    # Point 3: the usual shapes of an early exit pass.
    EXIT_CASES = (
        ("gate", '        if (error !is AxeptioError.Network) {\n            Log.w("t", "not network")\n            return\n        }\n', "pass"),
        ("gate", '        if (error !is AxeptioError.Network) { Log.w("t", "not network"); return }\n', "pass"),
        ("gate", '        if (error !is AxeptioError.Network) { Log.w("t", "not network") }\n', "finding"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> Unit\n            else -> return\n        }\n", "pass"),
        ("gate", "        when (error) { is AxeptioError.Network -> Unit; else -> return }\n", "pass"),
        ("gate", '        when (error) {\n            !is AxeptioError.Network -> { Log.w("t", "x"); return }\n            else -> Unit\n        }\n', "pass"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> return\n            else -> Unit\n        }\n", "finding"),
        ("gate", '        when (error) {\n            is AxeptioError.Network -> Unit\n            else -> Log.w("t", "x")\n        }\n', "finding"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> Unit\n            else -> if (x) { return }\n        }\n", "finding"),
        ("gate", "        when (other) {\n            is Foo -> { when (error) { is AxeptioError.Network -> Unit } }\n            else -> return\n        }\n", "finding"),
        # Round 4 (#12 at 3f9932d, review 6368883758): every non-Network error must exit, and only
        # an unconditional `return` is an exit.
        ("gate", "        when (error) { is AxeptioError.InvalidAuthToken, is AxeptioError.Network -> Unit; else -> return }\n", "finding"),
        ("gate", '        when (error) {\n            is AxeptioError.Network -> Unit\n            is AxeptioError.InvalidAuthToken -> Log.w("t", "x")\n            else -> return\n        }\n', "finding"),
        ("gate", '        when (error) {\n            is AxeptioError.InvalidAuthToken -> Log.w("t", "x")\n            !is AxeptioError.Network -> return\n        }\n', "finding"),
        ("gate", '        when (error) { !is AxeptioError.Network -> Log.w("t", "x"); else -> Unit }\n', "finding"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> Unit\n            is AxeptioError.InvalidAuthToken -> return\n            else -> return\n        }\n", "pass"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> Unit\n            is AxeptioError.InvalidAuthToken -> return\n        }\n", "finding"),
        ("gate", "        when (error) {\n            is AxeptioError.Network -> when (mode) {\n                Mode.A -> go()\n                else -> return\n            }\n        }\n", "finding"),
        ("gate", "        if (error !is AxeptioError.Network) {\n            if (verbose)\n                return\n        }\n", "finding"),
        ("gate", '        if (error !is AxeptioError.Network) {\n            if (verbose) Log.w("t", "x") else\n                return\n        }\n', "finding"),
        ("gate", '        if (error !is AxeptioError.Network) {\n            if (verbose) Log.w("t", "x")\n            else\n                return\n        }\n', "finding"),
        ("gate", '        if (error !is AxeptioError.Network) {\n            if (verbose) {\n                Log.w("t", "x")\n            }\n            return\n        }\n', "pass"),
        ("limit", "        if (attempts >= maxAttempts) {\n            if (strict)\n                return\n        }\n", "finding"),
        ("limit", '        if (attempts >= maxAttempts) {\n            if (verbose) Log.w("t", "gave up")\n            return\n        }\n', "pass"),
        ("limit", '        if (attempts >= maxAttempts) {\n            while (busy()) Thread.yield()\n            return\n        }\n', "pass"),
        ("limit", "        if (attempts >= maxAttempts) {\n            for (l in listeners)\n                return\n        }\n", "finding"),
        ("limit", "        if (attempts >= maxAttempts) {\n            if (strict)\n                if (verbose)\n                    return\n        }\n", "finding"),
        ("limit", '        if (attempts >= maxAttempts) {\n            Log.w("t", "gave up")\n            return\n        }\n', "pass"),
        ("limit", '        if (attempts >= maxAttempts) { Log.w("t", "gave up") }\n', "finding"),
    )

    def test_config_fetch_failed_early_exit_shapes(self):
        for step, code, want in self.EXIT_CASES:
            with self.subTest(step=step, code=code.strip()):
                got = self.and05(self.retry_starter().replace(self.RETRY[step], code))
                self.assertEqual(got, "pass" if want == "pass" else "finding:app/src/AxeptioStarter.kt")

    def test_config_fetch_failed_java_braced_gate_passes(self):
        java = ("import io.axeptio.sdk.AxeptioSDK;\nclass Main {\n"
                # MSK-595: countDown() releases the retry only on a CountDownLatch the file declares.
                "    private final CountDownLatch online = new CountDownLatch(1);\n"
                "    void onStatus(ConsentStatus s) {\n"
                "        if (s instanceof ConsentStatus.ConfigFetchFailed) {\n"
                "            if (!(error instanceof AxeptioError.Network)) {\n                Log.w(\"t\", \"x\");\n                return;\n            }\n"
                "            if (attempts >= MAX_ATTEMPTS) {\n                return;\n            }\n"
                "            attempts++;\n"
                "            boolean ok = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);\n"
                # MSK-593: the callback must read the validated state before it releases the retry.
                "            cm.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {\n"
                "                @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {\n"
                "                    if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) online.countDown();\n"
                "                }\n            });\n            online.await();\n"
                "            Thread.sleep(2000);\n            AxeptioSDK.shutdown();\n"
                "            awaitStatus(ConsentStatus.NotInitialized);\n            AxeptioSDK.initialize(app, config);\n"
                "        }\n    }\n}\n")
        self.assertEqual([r["outcome"] for r in self.and05_rows({"app/src/Main.java": java})], ["pass"])

    # MSK-595 (#19, review 6393063699): four callback shapes that never release the retry on a validated network.
    REGISTER = "cm.registerDefaultNetworkCallback(cb)"
    OK = "if (caps.hasCapability(NET_CAPABILITY_VALIDATED)) { cont.resume(Unit) }"

    @staticmethod
    def callback_object(body):
        return ("object : ConnectivityManager.NetworkCallback() {\n"
                " override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {\n"
                + body + "\n }\n}")

    def test_and05_guarded_resume_of_the_registered_callback_waits(self):
        self.assertTrue(audit._and05_callback_waits("val cb = " + self.callback_object(self.OK) + "\n" + self.REGISTER))

    def test_and05_unrelated_send_under_the_guard_is_no_resume(self):
        # Thread 4963548548: `send`/`offer`/`complete` are generic names; only a waiting primitive releases the retry.
        for call in ('analytics.send("validated")', "events.offer(Unit)", "job.complete()", "tracker.countDown()",
                     'send("validated")'):
            with self.subTest(call):
                body = "if (caps.hasCapability(NET_CAPABILITY_VALIDATED)) { " + call + " }"
                code = "val cb = " + self.callback_object(body) + "\n" + self.REGISTER
                self.assertFalse(audit._and05_callback_waits(code))

    def test_and05_send_to_a_waiting_primitive_of_the_file_resumes(self):
        for decl, call in (("val ready = Channel<Unit>(Channel.CONFLATED)", "ready.trySend(Unit)"),
                           ("private val ready = CompletableDeferred<Unit>()", "ready.complete(Unit)"),
                           ("val latch = CountDownLatch(1)", "latch.countDown()"),
                           ("private final CountDownLatch latch = new CountDownLatch(1);", "latch.countDown()")):
            with self.subTest(call):
                body = "if (caps.hasCapability(NET_CAPABILITY_VALIDATED)) { " + call + " }"
                code = "val cb = " + self.callback_object(body) + "\n" + self.REGISTER
                self.assertFalse(audit._and05_callback_waits(code))
                self.assertTrue(audit._and05_callback_waits(code, text=decl + "\n" + code))

    def test_and05_send_of_a_callback_flow_resumes(self):
        body = "if (caps.hasCapability(NET_CAPABILITY_VALIDATED)) { trySend(Unit) }"
        code = "callbackFlow {\nval cb = " + self.callback_object(body) + "\n" + self.REGISTER + "\n}"
        self.assertTrue(audit._and05_callback_waits(code))

    def test_and05_send_beside_an_unrelated_callback_flow_is_no_resume(self):
        # #20 (thread 4964370473): only the flow that encloses the registration owns a bare `send`.
        body = "if (caps.hasCapability(NET_CAPABILITY_VALIDATED)) { trySend(Unit) }"
        code = "val cb = " + self.callback_object(body) + "\n" + self.REGISTER
        for name, flow in (("before", "callbackFlow { awaitClose() }\n" + code),
                           ("after", code + "\nchannelFlow<Unit> { send(Unit) }")):
            with self.subTest(name):
                self.assertFalse(audit._and05_callback_waits(flow))
        self.assertFalse(audit._and05_callback_waits(code, text="val f = callbackFlow { awaitClose() }\n" + code))

    def test_and05_reassignment_in_a_closed_block_is_not_ignored(self):
        # Thread 4963548623: `cb = …` in a closed block replaces the outer object; only a `val`/`var` there shadows it.
        code = ("var cb = " + self.callback_object(self.OK) + "\nrun { cb = " + self.callback_object("cont.resume(Unit)")
                + " }\n" + self.REGISTER)
        self.assertFalse(audit._and05_callback_waits(code))

    def test_and05_literal_first_comparison_keeps_its_polarity(self):
        # Thread 4963548677: `false == read` and `true != read` are negated reads.
        for cond, want in (("false == caps.hasCapability(NET_CAPABILITY_VALIDATED)", False),
                           ("true != caps.hasCapability(NET_CAPABILITY_VALIDATED)", False),
                           ("true == caps.hasCapability(NET_CAPABILITY_VALIDATED)", True),
                           ("false != caps.hasCapability(NET_CAPABILITY_VALIDATED)", True),
                           ("cont.isActive && false == caps.hasCapability(NET_CAPABILITY_VALIDATED)", False)):
            with self.subTest(cond):
                code = "val cb = " + self.callback_object("if (" + cond + ") { cont.resume(Unit) }") + "\n" + self.REGISTER
                self.assertEqual(audit._and05_callback_waits(code), want)

    def test_and05_extension_helper_on_another_receiver_is_no_validated_read(self):
        # Thread 4963548731: an extension helper reads validation only on a NetworkCapabilities receiver.
        helper = ("    private fun NetworkCapabilities?.isValidated() =\n"
                  "        this?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true\n")
        for receiver, want in (("status", "finding:app/src/AxeptioStarter.kt"), ("caps", "pass"),
                               ("cm.getNetworkCapabilities(network)?", "pass")):
            with self.subTest(receiver):
                handler = (self.CAPS + "                    if (" + receiver + ".isValidated()) cont.resume(Unit)\n"
                           "                }\n")
                text = self.retry_starter().replace(self.AWAIT_NETWORK, self.callback_wait(handler) + helper)
                self.assertEqual(self.and05(text), want)

    def test_and05_rule_change_retires_old_findings(self):
        self.assertEqual(audit.REVISION.get("AND-05"), 3)

    def test_auth_token_value_in_a_log_is_masked(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {
                "app/build.gradle.kts": self.GRADLE,
                "app/src/App.kt": 'import io.axeptio.sdk.AxeptioSDK\nLog.d("authToken", "authToken=Abc123Def456")\n',
            })
            text = json.dumps(audit.scan(d, LATEST))
        self.assertNotIn("Abc123Def456", text)

    def test_negated_debug_guard_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/App.kt": ("import io.axeptio.sdk.AxeptioSDK\nif (!BuildConfig.DEBUG) {\n"
                               "    environment = AxeptioEnvironment.Staging\n}\n"),
        })
        self.assertEqual(got["AUTH-04"], "finding:app/src/App.kt")

    STAGING = "import io.axeptio.sdk.AxeptioSDK\nval e = AxeptioEnvironment.Staging\n"

    def auth04(self, rel):
        return self.scan({"app/build.gradle.kts": self.GRADLE, rel: self.STAGING})["AUTH-04"]

    def test_auth04_skips_debug_source_sets(self):
        for folder in ("debug", "freeDebug", "minApi24Debug", "free_v2Debug"):
            with self.subTest(folder=folder):
                self.assertEqual(self.auth04(f"app/src/{folder}/kotlin/Env.kt"), "pass")

    def test_auth04_skips_unit_test_source_sets(self):
        for folder in ("test", "testDebug", "testFreeDebug", "testRelease", "testMinApi24Debug", "testFixtures"):
            with self.subTest(folder=folder):
                self.assertEqual(self.auth04(f"app/src/{folder}/kotlin/EnvTest.kt"), "pass")

    def test_auth04_skips_instrumented_test_source_sets(self):
        for folder in ("androidTest", "androidTestDebug", "androidTestRelease"):
            with self.subTest(folder=folder):
                self.assertEqual(self.auth04(f"app/src/{folder}/kotlin/EnvTest.kt"), "pass")

    def test_auth04_fires_in_main_and_release_without_guard(self):
        for folder in ("main", "release"):
            with self.subTest(folder=folder):
                rel = f"app/src/{folder}/kotlin/Env.kt"
                self.assertEqual(self.auth04(rel), f"finding:{rel}")

    def test_auth04_fires_in_shipped_flavours_starting_with_test(self):
        for folder in ("testing", "testFlight"):
            with self.subTest(folder=folder):
                rel = f"app/src/{folder}/kotlin/Env.kt"
                self.assertEqual(self.auth04(rel), f"finding:{rel}")

    def test_auth04_fires_in_release_flavours_starting_with_test(self):
        for folder in ("testingRelease", "testFlightRelease", "testFreeRelease"):
            with self.subTest(folder=folder):
                rel = f"app/src/{folder}/kotlin/Env.kt"
                self.assertEqual(self.auth04(rel), f"finding:{rel}")

    def test_auth04_fires_for_debug_package_under_main(self):
        rel = "app/src/main/java/com/acme/debug/Env.kt"
        self.assertEqual(self.auth04(rel), f"finding:{rel}")

    def test_auth04_fires_outside_a_src_folder(self):
        rel = "debug/Env.kt"
        self.assertEqual(self.auth04(rel), f"finding:{rel}")

    STAGING_SWIFT = "import AxeptioSDK\nlet environment: AxeptioEnvironment = .staging\n"
    UNIT, UI, APP = ("com.apple.product-type.bundle.unit-test", "com.apple.product-type.bundle.ui-testing",
                     "com.apple.product-type.application")

    @staticmethod
    def pbxproj(targets, synced=""):
        """A minimal project.pbxproj: one group per folder under the main group; each target compiles its files."""
        objs, folders, refs, ids = [], {}, {}, iter(range(100, 1000))
        for f in sorted({f for _, _, files in targets for f in files}):
            folder, name = f.rsplit("/", 1)
            refs[f] = f"R{next(ids)}"
            objs.append(f'{refs[f]} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; '
                        f'path = {name}; sourceTree = "<group>"; }};')
            folders.setdefault(folder, []).append(refs[f])
        groups, tids = [], []
        for folder, children in folders.items():
            groups.append(f"G{next(ids)}")
            objs.append(f'{groups[-1]} = {{isa = PBXGroup; children = ({", ".join(children)}, ); '
                        f'path = {folder}; sourceTree = "<group>"; }};')
        for name, product_type, files in targets:
            bids = [f"B{next(ids)}" for _ in files]
            objs += [f"{b} /* in Sources */ = {{isa = PBXBuildFile; fileRef = {refs[f]}; }};" for b, f in zip(bids, files)]
            phase, tids = f"P{next(ids)}", tids + [f"T{next(ids)}"]
            objs.append(f'{phase} /* Sources */ = {{isa = PBXSourcesBuildPhase; files = ({", ".join(bids)}, ); }};')
            objs.append(f'{tids[-1]} /* {name} */ = {{isa = PBXNativeTarget; buildPhases = ({phase}, ); name = {name}; '
                        f'productType = "{product_type}"; }};')
        objs.append(f'M1 = {{isa = PBXGroup; children = ({", ".join(groups)}, ); sourceTree = "<group>"; }};')
        objs.append(f'J1 /* Project object */ = {{isa = PBXProject; mainGroup = M1; targets = ({", ".join(tids)}, ); }};')
        return ("// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjects = {\n" + "\n".join(objs) + synced
                + "\n\t};\n\trootObject = J1;\n}\n")

    def ios_auth04(self, rel, project):
        return self.scan({"Package.resolved": self.IOS_PIN, "App/App.swift": "import AxeptioSDK\n",
                          rel: self.STAGING_SWIFT, **project})["AUTH-04"]

    def test_auth04_skips_swift_only_in_xcode_test_targets(self):
        for product_type in (self.UNIT, self.UI):
            for root in ("", "ios/"):
                with self.subTest(product_type=product_type, root=root):
                    project = self.pbxproj([("App", self.APP, ["App/App.swift"]),
                                            ("AppTests", product_type, ["AppTests/EnvTests.swift"])])
                    files = {f"{root}App.xcodeproj/project.pbxproj": project}
                    self.assertEqual(self.ios_auth04(f"{root}AppTests/EnvTests.swift", files), "pass")

    def test_auth04_resolves_project_root_relative_file_references(self):
        project = self.pbxproj([("App", self.APP, ["App/App.swift"]), ("AppTests", self.UNIT, ["AppTests/EnvTests.swift"])])
        project = project.replace('path = EnvTests.swift; sourceTree = "<group>"', "path = Checks/EnvTests.swift; sourceTree = SOURCE_ROOT")
        self.assertEqual(self.ios_auth04("Checks/EnvTests.swift", {"App.xcodeproj/project.pbxproj": project}), "pass")

    PACKAGE = ('// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: "Kit", targets: [\n'
               '    .target(name: "Kit", dependencies: [.product(name: "AxeptioSDK", package: "native-ios-sdk")]),\n'
               '    .testTarget(name: "KitTests", dependencies: [.target(name: "Kit")]),\n'
               '    .testTarget(name: "KitIntegration", dependencies: ["Kit"], path: "Checks/Integration"),\n])\n')

    def test_auth04_skips_swift_only_in_spm_test_targets(self):
        for rel in ("Tests/KitTests/EnvTests.swift", "Checks/Integration/EnvTests.swift",
                    "Kit/Tests/KitTests/EnvTests.swift"):
            with self.subTest(rel=rel):
                package = "Kit/Package.swift" if rel.startswith("Kit/") else "Package.swift"
                self.assertEqual(self.ios_auth04(rel, {package: self.PACKAGE}), "pass")

    def test_auth04_reads_spm_literals_with_commas_and_comments(self):
        for rel, target in (("Tests/Kit,Extra/EnvTests.swift", '.testTarget(name: "KitTests", path: "Tests/Kit,Extra")'),
                            ("Tests/A,B/EnvTests.swift", '.testTarget(name: "A,B", dependencies: ["Kit"])'),
                            ("Checks/Legacy/EnvTests.swift", '.testTarget(name: "KitTests", // moved (legacy\n        path: "Checks/Legacy")'),
                            ("Checks/Legacy/EnvTests.swift", '.testTarget(name: "KitTests", /* moved (legacy */ path: "Checks/Legacy")')):
            with self.subTest(target=target):
                package = f'let package = Package(name: "Kit", targets: [\n    .target(name: "Kit"),\n    {target},\n])\n'
                self.assertEqual(self.ios_auth04(rel, {"Package.swift": package}), "pass")

    def test_auth04_ignores_spm_declarations_in_comments_and_strings(self):
        fake = '.testTarget(name: "Fake", path: "App")'
        for package in (f"// {fake}\n", f"/* old:\n   {fake} */\n", f"/* a /* nested */ {fake} */\n",
                        f'let note = "{fake.replace(chr(34), chr(92) + chr(34))}"\n',
                        f'.target(name: "Kit", path: "Sources/Kit" /* , {fake} */)\n'):
            with self.subTest(package=package):
                self.assertEqual(self.ios_auth04("App/Env.swift", {"Package.swift": package}), "finding:App/Env.swift")

    def test_auth04_fires_when_package_swift_is_unreadable(self):
        rel = "Tests/KitTests/EnvTests.swift"
        for target in ('.testTarget(name: "KitTests", path: "Tests/KitTests', '.testTarget(name: "KitTests", path: "Tests/\\(kit)")',
                       '.testTarget(name: "KitTests", path: root + "/KitTests")', '.testTarget(name: "KitTests", path: #"Tests"#)',
                       '.testTarget(name: "KitTests") /* unterminated',
                       '.testTarget(name: "KitTests"),\n    .target(name: "Kit", path: kitPath)',
                       '.testTarget(name: "KitTests", path: "Tests/KitTests"',
                       '.testTarget(name: "KitTests", dependencies: ["Kit")'):
            with self.subTest(target=target):
                package = f'let package = Package(name: "Kit", targets: [\n    {target},\n])\n'
                self.assertEqual(self.ios_auth04(rel, {"Package.swift": package}), f"finding:{rel}")

    def test_auth04_fires_for_a_file_excluded_from_a_spm_test_target_but_built_by_a_library(self):
        rel = "Tests/KitTests/EnvTests.swift"
        package = ('let package = Package(name: "Kit", targets: [\n'
                   '    .testTarget(name: "KitTests", exclude: ["EnvTests.swift"]),\n'
                   '    .target(name: "Kit", path: "Tests/KitTests", sources: ["EnvTests.swift"]),\n])\n')
        self.assertEqual(self.ios_auth04(rel, {"Package.swift": package}), f"finding:{rel}")

    def test_auth04_fires_in_spm_library_target(self):
        rel = "Sources/Kit/Env.swift"
        self.assertEqual(self.ios_auth04(rel, {"Package.swift": self.PACKAGE}), f"finding:{rel}")

    def test_auth04_fires_for_swift_shared_by_app_and_test_targets(self):
        rel = "Shared/Env.swift"
        project = self.pbxproj([("App", self.APP, ["App/App.swift", rel]), ("AppTests", self.UNIT, [rel])])
        self.assertEqual(self.ios_auth04(rel, {"App.xcodeproj/project.pbxproj": project}), f"finding:{rel}")
        package = self.PACKAGE.replace('    .testTarget(name: "KitTests"',
                                       '    .executableTarget(name: "Tool", path: "Tests"),\n    .testTarget(name: "KitTests"')
        rel = "Tests/KitTests/EnvTests.swift"
        self.assertEqual(self.ios_auth04(rel, {"Package.swift": package}), f"finding:{rel}")

    def test_auth04_fires_for_swift_in_an_xcode_app_target_and_a_spm_test_target(self):
        rel = "Tests/KitTests/EnvTests.swift"
        project = self.pbxproj([("App", self.APP, ["App/App.swift", rel])])
        self.assertEqual(self.ios_auth04(rel, {"App.xcodeproj/project.pbxproj": project, "Package.swift": self.PACKAGE}),
                         f"finding:{rel}")

    def test_auth04_fires_in_app_extension_targets(self):
        for product_type in ("com.apple.product-type.app-extension", "com.apple.product-type.framework"):
            with self.subTest(product_type=product_type):
                rel = "Widget/Env.swift"
                project = self.pbxproj([("App", self.APP, ["App/App.swift"]), ("Widget", product_type, [rel])])
                self.assertEqual(self.ios_auth04(rel, {"App.xcodeproj/project.pbxproj": project}), f"finding:{rel}")

    SYNCED = ('\nS1 = {isa = PBXFileSystemSynchronizedRootGroup; path = AppTests; sourceTree = "<group>"; };'
              '\nT9 /* AppTests */ = {isa = PBXNativeTarget; buildPhases = ( ); fileSystemSynchronizedGroups = (S1, ); '
              'name = AppTests; productType = "com.apple.product-type.bundle.unit-test"; };')

    def synced_project(self, synced=SYNCED):
        project = self.pbxproj([("App", self.APP, ["App/App.swift"])], synced)
        return project.replace("M1 = {isa = PBXGroup; children = (G", "M1 = {isa = PBXGroup; children = (S1, G")

    def test_auth04_skips_swift_in_a_synchronized_test_folder(self):
        project = self.synced_project()
        self.assertEqual(self.ios_auth04("AppTests/EnvTests.swift", {"App.xcodeproj/project.pbxproj": project}), "pass")

    def test_auth04_fires_when_target_membership_is_unknown(self):
        rel = "AppTests/EnvTests.swift"
        tests = ("AppTests", self.UNIT, [rel])
        exceptions = self.SYNCED.replace("path = AppTests;", "exceptions = (E1, ); path = AppTests;") + (
            "\nE1 = {isa = PBXFileSystemSynchronizedBuildFileExceptionSet; membershipExceptions = (EnvTests.swift, ); target = T9; };")
        cases = {
            "no project": {},
            "not referenced": {"App.xcodeproj/project.pbxproj": self.pbxproj([("App", self.APP, ["App/App.swift"])])},
            "in no target": {"App.xcodeproj/project.pbxproj": self.pbxproj([tests]).replace(
                "isa = PBXSourcesBuildPhase", "isa = PBXResourcesBuildPhase")},
            "unparseable": {"App.xcodeproj/project.pbxproj": self.pbxproj([tests])[:-40]},
            "orphaned file reference": {"App.xcodeproj/project.pbxproj": self.pbxproj([tests]).replace(
                "path = EnvTests.swift;", "path = AppTests/EnvTests.swift;").replace("children = (R100, )", "children = ( )")},
            "second project unparseable": {"App.xcodeproj/project.pbxproj": self.pbxproj([tests]),
                                           "Tools.xcodeproj/project.pbxproj": "<<<<<<< HEAD\n{ objects = { }; }\n"},
            "other project folder": {"Other/App.xcodeproj/project.pbxproj": self.pbxproj([tests])},
            "synchronized folder with exceptions": {"App.xcodeproj/project.pbxproj": self.synced_project(exceptions)},
            "build products reference": {"App.xcodeproj/project.pbxproj": self.pbxproj([tests]).replace(
                'path = EnvTests.swift; sourceTree = "<group>"', "path = EnvTests.swift; sourceTree = BUILT_PRODUCTS_DIR")},
            "build file without a file reference": {"App.xcodeproj/project.pbxproj": self.pbxproj(
                [("AppTests", self.UNIT, ["AppTests/Other.swift"])]).replace("fileRef = ", "productRef = ")},
            "SPM target named by a variable": {"Package.swift": '.testTarget(name: suite, path: "AppTests")\n'},
        }
        for case, project in cases.items():
            with self.subTest(case=case):
                self.assertEqual(self.ios_auth04(rel, project), f"finding:{rel}")

    def test_plist_parses_old_style_property_lists(self):
        cases = {
            '// !$*UTF8*$!\n{ a = "x y"; /* c */ l = (b, "c/d", ); n = { k = v; }; }\n':
                {"a": "x y", "l": ["b", "c/d"], "n": {"k": "v"}},
            "{ l = (b, c); }": {"l": ["b", "c"]},
            "{ e = (); d = {}; }": {"e": [], "d": {}},
            '{ "a b" = ";"; }': {"a b": ";"},
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(audit._plist(text), expected)

    def test_plist_rejects_malformed_text(self):
        for text in ("{ a = b; } /* open", "{ a b; }", "{ a = b }", "{ a = ; }", "{ l = (b c); }", "{ a = b; } c",
                     "{ a = b;", "{ l = (b,", "", '{ a = "b; }', "{ ; }", ")"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    audit._plist(text)

    def test_auth04_fires_when_pbxproj_nesting_exhausts_the_stack(self):
        rel = "AppTests/StagingTests.swift"
        nested = "(" * 5000 + ")" * 5000
        self.assertEqual(self.ios_auth04(rel, {"App.xcodeproj/project.pbxproj": "{ objects = " + nested + "; }"}),
                         f"finding:{rel}")

    def auth04_in(self, build, folders, build_file="app/build.gradle.kts", extra=None):
        """AUTH-04 outcome per source-set folder, with `build` as the module's build file."""
        got = {}
        for folder in folders:
            rel = f"app/src/{folder}/kotlin/Env.kt"
            files = {build_file: self.GRADLE + build, rel: self.STAGING, **(extra or {})}
            got[folder] = "pass" if self.scan(files)["AUTH-04"] == "pass" else "finding"
        return got

    KTS_FLAVOURS = ('android {\n    flavorDimensions += listOf("tier", "env")\n    productFlavors {\n'
                    '        create("free") { dimension = "tier" }\n        create("paid") { dimension = "tier" }\n'
                    '        create("prod") { dimension = "env" }\n        create("dev") { dimension = "env" }\n    }\n')

    def test_auth04_skips_debuggable_build_type_source_set_kotlin_dsl(self):
        build = ('android {\n    buildTypes {\n        create("qa") {\n            isDebuggable = true\n        }\n'
                 '        getByName("staging") { isDebuggable = true }\n    }\n}\n')
        self.assertEqual(self.auth04_in(build, ("qa", "staging")), {"qa": "pass", "staging": "pass"})

    def test_auth04_skips_debuggable_build_type_source_set_groovy_dsl(self):
        build = "android {\n    buildTypes {\n        qa {\n            debuggable true\n        }\n    }\n}\n"
        self.assertEqual(self.auth04_in(build, ("qa",), build_file="app/build.gradle"), {"qa": "pass"})

    def test_auth04_init_with_debug_inherits_debuggable_unless_set_false(self):
        kts = 'android { buildTypes {\n    create("qa") { initWith(getByName("debug")) }\n' \
              '    create("beta") {\n        initWith(getByName("debug"))\n        isDebuggable = false\n    }\n} }\n'
        self.assertEqual(self.auth04_in(kts, ("qa", "beta")), {"qa": "pass", "beta": "finding"})
        groovy = "android { buildTypes {\n    qa {\n        initWith debug\n    }\n" \
                 "    beta {\n        initWith debug\n        debuggable false\n    }\n} }\n"
        self.assertEqual(self.auth04_in(groovy, ("qa", "beta"), build_file="app/build.gradle"),
                         {"qa": "pass", "beta": "finding"})

    def test_auth04_skips_flavoured_debuggable_variants_in_dimension_order(self):
        build = self.KTS_FLAVOURS + '    buildTypes { create("qa") { isDebuggable = true } }\n}\n'
        got = self.auth04_in(build, ("freeProdQa", "paidDevQa", "freeDevQa", "prodFreeQa", "freeProd", "free"))
        self.assertEqual(got, {"freeProdQa": "pass", "paidDevQa": "pass", "freeDevQa": "pass",
                               "prodFreeQa": "finding", "freeProd": "finding", "free": "finding"})

    def test_auth04_fires_in_non_debuggable_custom_build_type(self):
        build = self.KTS_FLAVOURS + ('    buildTypes {\n        create("staging") { isDebuggable = false }\n'
                                     '        create("beta") { minifyEnabled = true }\n    }\n}\n')
        got = self.auth04_in(build, ("staging", "beta", "freeProdBeta"))
        self.assertEqual(got, {"staging": "finding", "beta": "finding", "freeProdBeta": "finding"})

    def test_auth04_test_variant_source_set_resolved_from_declared_flavours(self):
        def flavours(*names):
            return ('android {\n    flavorDimensions "store"\n    productFlavors {\n'
                    + "".join(f"        {n} {{ dimension 'store' }}\n" for n in names) + "    }\n}\n")
        groovy = "app/build.gradle"
        self.assertEqual(self.auth04_in(flavours("free"), ("testFreeRelease",), build_file=groovy), {"testFreeRelease": "pass"})
        self.assertEqual(self.auth04_in(flavours("flight"), ("testFlightRelease",), build_file=groovy), {"testFlightRelease": "pass"})
        self.assertEqual(self.auth04_in(flavours("testFlight"), ("testFlightRelease",), build_file=groovy),
                         {"testFlightRelease": "finding"})
        self.assertEqual(self.auth04_in(flavours("flight", "testFlight"), ("testFlightRelease",), build_file=groovy),
                         {"testFlightRelease": "finding"})
        plugin = 'plugins { id("acme.android.flavours") }\n'
        self.assertEqual(self.auth04_in(plugin, ("testFreeRelease",)), {"testFreeRelease": "finding"})
        no_dimension = "android {\n    productFlavors {\n        free {}\n    }\n}\n"
        self.assertEqual(self.auth04_in(no_dimension, ("testFreeRelease",), build_file=groovy), {"testFreeRelease": "finding"})

    def test_auth04_skips_kmp_test_source_sets(self):
        kmp = ('kotlin {\n    androidTarget()\n    jvm()\n    iosX64("sim")\n    iosArm64()\n    sourceSets {\n'
               '        val iosTest by creating {\n            dependsOn(commonTest.get())\n        }\n'
               '        val iosMain by creating { dependsOn(commonMain.get()) }\n    }\n}\n'
               'android {\n    flavorDimensions += "ab"\n    productFlavors { create("abTest") { dimension = "ab" } }\n}\n')
        folders = ("commonTest", "androidUnitTest", "androidInstrumentedTest", "jvmTest", "simTest", "iosArm64Test",
                   "iosTest", "iosX64Test", "jsTest", "abTest", "iosMain")
        got = self.auth04_in(kmp, folders)
        self.assertEqual(got, {"commonTest": "pass", "androidUnitTest": "pass", "androidInstrumentedTest": "pass",
                               "jvmTest": "pass", "simTest": "pass", "iosArm64Test": "pass", "iosTest": "pass",
                               "iosX64Test": "finding", "jsTest": "finding", "abTest": "finding", "iosMain": "finding"})
        no_kotlin = self.auth04_in("", ("commonTest", "androidUnitTest", "jvmTest"))
        self.assertEqual(no_kotlin, {"commonTest": "pass", "androidUnitTest": "pass", "jvmTest": "finding"})

    def test_auth04_braces_inside_gradle_strings_do_not_shift_blocks(self):
        build = ('android {\n    buildTypes {\n        create("beta") { buildConfigField("String", "OPEN", "\\"{\\"") }\n'
                 '        create("rc") { buildConfigField("String", "URL", "\\"https://acme.io\\"") }\n'
                 '        create("qa") { isDebuggable = true }\n    }\n}\n'
                 'val sample = """android { buildTypes { create("staging") { isDebuggable = true } } }"""\n')
        got = self.auth04_in(build, ("beta", "rc", "qa", "staging"))
        self.assertEqual(got, {"beta": "finding", "rc": "finding", "qa": "pass", "staging": "finding"})

    def test_auth04_gradle_string_contents_are_not_read_as_code(self):
        kts = ('android {\n    buildTypes {\n'
               '        create("qa") { buildConfigField("String", "x", "\\"debuggable true\\"") }\n'
               '        create("rc") { resValue("string", "note", "initWith debug") }\n'
               '        create("beta") { resValue("string", "note", "isDebuggable = true") }\n    }\n}\n')
        self.assertEqual(self.auth04_in(kts, ("qa", "rc", "beta")), {"qa": "finding", "rc": "finding", "beta": "finding"})
        groovy = "android { buildTypes {\n    qa { buildConfigField 'String', 'x', '\"initWith debug\"' }\n} }\n"
        self.assertEqual(self.auth04_in(groovy, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})

    def test_auth04_kmp_target_call_inside_a_string_is_not_a_target(self):
        kmp = 'kotlin {\n    iosArm64()\n    val docs = """jvm()"""\n}\n'
        self.assertEqual(self.auth04_in(kmp, ("jvmTest", "iosArm64Test")), {"jvmTest": "finding", "iosArm64Test": "pass"})

    def test_auth04_unbalanced_build_file_is_unreadable(self):
        unterminated = 'android {\n    buildTypes {\n        create("qa") { isDebuggable = true }\n    }\n// end\n'
        self.assertEqual(self.auth04_in(unterminated, ("qa",)), {"qa": "finding"})
        groovy_nested = ('android { buildTypes {\n    /* off /* Groovy comments do not nest */ beta { */\n'
                         '    qa { debuggable true }\n} }\nkotlin { jvm() }\n')
        self.assertEqual(self.auth04_in(groovy_nested, ("qa", "jvmTest"), build_file="app/build.gradle"),
                         {"qa": "finding", "jvmTest": "finding"})
        mismatched = 'android { buildTypes { qa { debuggable true; foo(] } } }\n'
        self.assertEqual(self.auth04_in(mismatched, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})
        head = 'val s = "open string\nval t = "\n'
        self.assertEqual(self.auth04_in(head + 'android { buildTypes { create("qa") { isDebuggable = true } } }\n', ("qa",)),
                         {"qa": "finding"})
        for tail in ("/* open comment\n", 'val s = "open string\n', "val c = '''open\n"):
            with self.subTest(tail=tail):
                build = 'android { buildTypes { create("qa") { isDebuggable = true } } }\n' + tail
                self.assertEqual(self.auth04_in(build, ("qa",)), {"qa": "finding"})

    def test_auth04_deep_nesting_does_not_crash(self):
        deep = 'android { buildTypes { create("qa") { isDebuggable = true } } }\nval x = ' + "{" * 20000 + "}" * 20000 + "\n"
        self.assertEqual(self.auth04_in(deep, ("qa",)), {"qa": "pass"})
        self.assertEqual(self.auth04_in(deep + "{\n", ("qa",)), {"qa": "finding"})

    def test_auth04_kotlin_nested_comments_are_comments(self):
        kts = ('android { buildTypes {\n    /* off /* nested */ create("beta") { isDebuggable = true } */\n'
               '    create("qa") { isDebuggable = true }\n} }\n')
        self.assertEqual(self.auth04_in(kts, ("beta", "qa")), {"beta": "finding", "qa": "pass"})
        groovy = "android { buildTypes {\n    /* a /* b */ qa { debuggable true }\n} }\n"
        self.assertEqual(self.auth04_in(groovy, ("qa",), build_file="app/build.gradle"), {"qa": "pass"})

    def test_auth04_groovy_triple_single_quoted_string_is_text(self):
        groovy = "android { buildTypes {\n    qa { buildConfigField 'String', 'NOTE', '''it's debuggable true''' }\n} }\n"
        self.assertEqual(self.auth04_in(groovy, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})
        multiline = "android { buildTypes {\n    qa { debuggable true; buildConfigField 'String', 'N', '''a\n{''' }\n} }\n"
        self.assertEqual(self.auth04_in(multiline, ("qa",), build_file="app/build.gradle"), {"qa": "pass"})

    def test_auth04_string_templates_with_quotes_and_braces_are_text(self):
        kts = ('android { buildTypes {\n'
               '    create("beta") { buildConfigField("String", "A", "\\"${if (ci) "}" else "{"}\\"") }\n'
               '    create("qa") { isDebuggable = true; buildConfigField("String", "B", "${map["k"]}") }\n} }\n')
        self.assertEqual(self.auth04_in(kts, ("beta", "qa")), {"beta": "finding", "qa": "pass"})

    def test_auth04_unreadable_flavours_exclude_nothing(self):
        build = "android {\n    productFlavors {\n        free {}\n    }\n    buildTypes { qa { debuggable true } }\n}\n"
        self.assertEqual(self.auth04_in(build, ("qa", "freeQa"), build_file="app/build.gradle"),
                         {"qa": "finding", "freeQa": "finding"})
        empty_dimension = ('android {\n    flavorDimensions "tier", "env"\n    productFlavors { free { dimension "tier" } }\n'
                           '    buildTypes { qa { debuggable true } }\n}\n')
        self.assertEqual(self.auth04_in(empty_dimension, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})
        unreadable_types = ('android {\n    flavorDimensions "store"\n    productFlavors { free { dimension "store" } }\n'
                            '    buildTypes { all { minifyEnabled true } }\n}\n')
        self.assertEqual(self.auth04_in(unreadable_types, ("testFreeRelease",), build_file="app/build.gradle"),
                         {"testFreeRelease": "finding"})

    def test_auth04_single_dimension_is_the_default_dimension(self):
        build = 'android {\n    flavorDimensions "store"\n    productFlavors { free {} }\n    buildTypes { qa { debuggable true } }\n}\n'
        self.assertEqual(self.auth04_in(build, ("freeQa",), build_file="app/build.gradle"), {"freeQa": "pass"})

    def test_auth04_unknown_container_content_makes_build_types_unreadable(self):
        for other in ("configureEach { isDebuggable = false }", "all { isDebuggable = false }",
                      'named("qa") { isDebuggable = false }', 'println("types")'):
            with self.subTest(other=other):
                build = f'android {{ buildTypes {{\n    create("qa") {{ isDebuggable = true }}\n    {other}\n}} }}\n'
                self.assertEqual(self.auth04_in(build, ("qa",)), {"qa": "finding"})
        no_dimensions = "android {\n    productFlavors { all { minifyEnabled true } }\n    buildTypes { qa { debuggable true } }\n}\n"
        self.assertEqual(self.auth04_in(no_dimensions, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})
        stray = ('android {\n    buildTypes { create("qa") { isDebuggable = true } }\n'
                 '    buildTypes.getByName("qa").isDebuggable = false\n}\n')
        self.assertEqual(self.auth04_in(stray, ("qa",)), {"qa": "finding"})
        flavours = ('android {\n    flavorDimensions += "tier"\n    productFlavors { create("free") { dimension = "tier" } }\n'
                    '    productFlavors.create("paid") { dimension = "tier" }\n    buildTypes { create("qa") { isDebuggable = true } }\n}\n')
        self.assertEqual(self.auth04_in(flavours, ("qa", "freeQa")), {"qa": "finding", "freeQa": "finding"})

    def test_auth04_debuggable_counts_only_as_a_direct_statement_of_the_type(self):
        build = 'android { buildTypes {\n    create("qa") {\n        if (ci) { isDebuggable = true }\n    }\n} }\n'
        self.assertEqual(self.auth04_in(build, ("qa",)), {"qa": "finding"})

    def test_auth04_conditional_or_computed_debuggable_leaves_the_type_unresolved(self):
        cases = {
            "no-brace if": ('create("qa") { if (ci) isDebuggable = true }', "finding"),
            "computed value after initWith": ('create("qa") {\n        initWith(getByName("debug"))\n        isDebuggable = ci\n    }', "finding"),
            "elvis": ('create("qa") { isDebuggable = ci ?: true }', "finding"),
            "true then nested false": ('create("qa") {\n        isDebuggable = true\n        if (ci) { isDebuggable = false }\n    }', "finding"),
            "nested false then true": ('create("qa") {\n        if (ci) { isDebuggable = false }\n        isDebuggable = true\n    }', "pass"),
        }
        for name, (types, want) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.auth04_in(f"android {{ buildTypes {{\n    {types}\n}} }}\n", ("qa",)), {"qa": want})
        groovy = "android { buildTypes {\n    qa { debuggable ci ? true : false }\n} }\n"
        self.assertEqual(self.auth04_in(groovy, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})

    def test_auth04_containers_count_only_as_direct_statements_of_android(self):
        qa = 'buildTypes { create("qa") { isDebuggable = true } }'
        for name, build in {
            "inside an if block": f"android {{\n    if (ci) {{ {qa} }}\n}}\n",
            "after a no-brace if": f"android {{\n    if (ci) {qa}\n}}\n",
            "android inside an if block": f"if (ci) {{\n    android {{ {qa} }}\n}}\n",
        }.items():
            with self.subTest(case=name):
                self.assertEqual(self.auth04_in(build, ("qa",)), {"qa": "finding"})

    def test_auth04_declared_dimension_without_flavours_excludes_nothing(self):
        build = 'android {\n    flavorDimensions "tier"\n    buildTypes { qa { debuggable true } }\n}\n'
        self.assertEqual(self.auth04_in(build, ("qa",), build_file="app/build.gradle"), {"qa": "finding"})

    def test_auth04_build_type_settings_apply_in_file_order(self):
        cases = {
            "initWith copies a non-debuggable debug": (
                'getByName("debug") { isDebuggable = false }\n    create("qa") { initWith(getByName("debug")) }', "finding"),
            "later block sets false": ('create("qa") { isDebuggable = true }\n    getByName("qa") { isDebuggable = false }', "finding"),
            "later block without the property keeps true": ('create("qa") { isDebuggable = true }\n    getByName("qa") { }', "pass"),
            "initWith copies a declared debug that keeps its default": (
                'getByName("debug") { isMinifyEnabled = false }\n    create("qa") { initWith(getByName("debug")) }', "pass"),
            "initWith over several lines": ('create("qa") {\n        initWith(\n            getByName("debug")\n        )\n    }', "pass"),
            "initWith after false": ('create("qa") {\n        isDebuggable = false\n        initWith(getByName("debug"))\n    }', "pass"),
        }
        for name, (types, want) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.auth04_in(f"android {{ buildTypes {{\n    {types}\n}} }}\n", ("qa",)), {"qa": want})

    def test_auth04_build_types_outside_the_module_file_stay_findings(self):
        qa = 'android { buildTypes { create("qa") { isDebuggable = true } } }\n'
        cases = {
            "apply from": ('apply from: "build-types.gradle"\n', {"app/build-types.gradle": "android { buildTypes { qa { debuggable true } } }\n"}),
            "buildSrc": ('plugins { id("acme.app") }\n', {"buildSrc/src/main/kotlin/acme.app.gradle.kts": qa}),
            "build-logic": ('plugins { id("acme.app") }\n', {"build-logic/convention/build.gradle.kts": qa}),
            "plugin": ('plugins { id("com.acme.buildtypes") version "1.0" }\n', None),
        }
        for name, (build, extra) in cases.items():
            with self.subTest(source=name):
                self.assertEqual(self.auth04_in(build, ("qa",), extra=extra), {"qa": "finding"})

    def test_auth04_declared_variants_never_remove_fixed_exclusions(self):
        build = self.KTS_FLAVOURS + '    buildTypes { getByName("debug") { isDebuggable = false } }\n}\n'
        folders = ("debug", "freeProdDebug", "test", "testRelease", "testFixtures", "androidTest")
        self.assertEqual(self.auth04_in(build, folders), dict.fromkeys(folders, "pass"))

    def test_auth04_revision_is_bumped(self):
        self.assertEqual(audit.REVISION.get("AUTH-04"), 6)

    STAGING_LINE = "let environment: AxeptioEnvironment = .staging\n"

    def ios_guard(self, code):
        """AUTH-04 outcome for App/Env.swift holding code; no project file, so target membership never exempts."""
        rel = "App/Env.swift"
        got = self.scan({"Package.resolved": self.IOS_PIN, "App/App.swift": "import AxeptioSDK\n",
                         rel: "import AxeptioSDK\n" + code})["AUTH-04"]
        return "finding" if got == f"finding:{rel}" else got

    def guarded(self, condition):
        return self.ios_guard(f"{condition}\n{self.STAGING_LINE}#endif\n")

    def test_auth04_ios_listed_conditions_exempt(self):
        for condition in ("#if DEBUG", "#if targetEnvironment(simulator)", "#if targetEnvironment( simulator )",
                          "#if (DEBUG)", "#if DEBUG // dev builds", "#if DEBUG /* dev */"):
            with self.subTest(condition=condition):
                self.assertEqual(self.guarded(condition), "pass")

    def test_auth04_ios_unlisted_conditions_are_findings(self):
        for condition in ("#if DEBUG_MENU", "#if NODEBUG", "#if STAGING", "#if QA", "#if INTERNAL",
                          "#if canImport(UIKit)", "#if os(iOS)", "#if targetEnvironment(macCatalyst)",
                          "#if DEBUG &&", "#if (DEBUG", "#if", "#if DEBUG)", "#if DEBUG FOO"):
            with self.subTest(condition=condition):
                self.assertEqual(self.guarded(condition), "finding")

    def test_auth04_ios_fires_when_condition_nesting_exhausts_the_stack(self):
        for condition in ("#if " + "(" * 5000 + "DEBUG" + ")" * 5000, "#if " + "!" * 5000 + "DEBUG"):
            with self.subTest(condition=condition[:12]):
                self.assertEqual(self.guarded(condition), "finding")

    def test_auth04_ios_directives_in_comments_or_multiline_strings_are_ignored(self):
        line = self.STAGING_LINE
        for code in (f"/*\n#if DEBUG\n*/\n{line}",
                     f'let s = """\n#if DEBUG\n"""\n{line}',
                     f'let s = #"""\n#if DEBUG\n"""#\n{line}',
                     f"/* outer\n/* inner */\n#if DEBUG\n*/\n{line}",
                     f"// #if DEBUG\n{line}",
                     f"let a = 1 // #if DEBUG\n{line}",
                     f'let s = "abc\n#if DEBUG\n{line}#endif\n',
                     f"#if DEBUG\nlet r = #/a /* b/#\n#endif\n{line}",
                     f"#if DEBUG\nlet r = ##/a /* b/##\n#endif\n{line}",
                     f"#if DEBUG\nlet r = #/\na /* b\n/#\n#endif\n{line}",
                     f"#if DEBUG\nlet r = #/a /* b\n#endif\n{line}",
                     f"#if DEBUG\nlet r = /x\\/*/\n#endif\n{line}",
                     f"#if DEBUG\nlet r = /a/ ; let b = 1 /* note\n#endif\n*/\n{line}"):
            with self.subTest(code=code):
                self.assertEqual(self.ios_guard(code), "finding")

    def test_auth04_ios_real_directive_after_comments_and_strings_still_exempts(self):
        line = self.STAGING_LINE
        for code in (f"/* note */\n#if DEBUG\n{line}#endif\n",
                     f"/* a /* b */ c */\n#if DEBUG\n{line}#endif\n",
                     f"/*\n/* nested */\n*/\n#if DEBUG\n{line}#endif\n",
                     f'let s = """\nx /* y\n"""\n#if DEBUG\n{line}#endif\n',
                     f'let s = "/*"\n#if DEBUG\n{line}#endif\n',
                     f'let s = "a \\"/*\\" b"\n#if DEBUG\n{line}#endif\n',
                     f'let s = "\\(d["/*"] ?? "x")"\n#if DEBUG\n{line}#endif\n',
                     f'let s = #"\\"#\n#if DEBUG\n{line}#endif\n',
                     f'let s = """\n\\(f(\n"/*"))\n"""\n#if DEBUG\n{line}#endif\n',
                     f"#if DEBUG\n/*\n#endif\n*/\n{line}#endif\n",
                     f'#if DEBUG\nlet s = """\n#else\n"""\n{line}#endif\n',
                     f"#if DEBUG\n/*\n#endif\n*/\nlet a = 1 /* x */ / 2\n{line}#endif\n",
                     f"#if DEBUG\nlet r = #/a+b/#\n{line}#endif\n",
                     f"#if DEBUG\nlet r = #/\na+ # comment\n/#\n{line}#endif\n",
                     f"#if DEBUG\nlet r = #/a/*b/#\n{line}#endif\n",
                     f'#if DEBUG\nlet r = #/a\\/#"/#\n{line}#endif\n',
                     f"let k = \\Foo.bar\n#if DEBUG\n{line}#endif\n"):
            with self.subTest(code=code):
                self.assertEqual(self.ios_guard(code), "pass")

    def test_auth04_ios_and_or_combinations(self):
        for condition, expected in (("#if DEBUG && FOO", "pass"), ("#if FOO && DEBUG", "pass"),
                                    ("#if DEBUG || STAGING", "finding"), ("#if STAGING || DEBUG", "finding"),
                                    ("#if DEBUG || targetEnvironment(simulator)", "pass"),
                                    ("#if FOO && (DEBUG || targetEnvironment(simulator))", "pass"),
                                    ("#if (DEBUG || STAGING) && FOO", "finding")):
            with self.subTest(condition=condition):
                self.assertEqual(self.guarded(condition), expected)

    def test_auth04_ios_negation_and_other_branches_are_findings(self):
        line = self.STAGING_LINE
        for code in (f"#if !DEBUG\n{line}#endif\n",
                     f"#if !(DEBUG)\n{line}#endif\n",
                     f"#if !targetEnvironment(simulator)\n{line}#endif\n",
                     f"#if DEBUG\nlet a = 1\n#else\n{line}#endif\n",
                     f"#if DEBUG\nlet a = 1\n#elseif STAGING\n{line}#endif\n",
                     f"#if DEBUG\nlet a = 1\n#elseif STAGING\nlet b = 2\n#else\n{line}#endif\n",
                     f"#if DEBUG\n#endif\n{line}"):
            with self.subTest(code=code):
                self.assertEqual(self.ios_guard(code), "finding")

    def test_auth04_ios_elseif_of_a_listed_condition_exempts(self):
        self.assertEqual(self.ios_guard(f"#if STAGING\nlet a = 1\n#elseif DEBUG\n{self.STAGING_LINE}#endif\n"), "pass")

    def test_auth04_ios_nested_endif_does_not_end_the_outer_block(self):
        line = self.STAGING_LINE
        for code in (f"#if DEBUG\n#if FOO\nlet a = 1\n#endif\n{line}#endif\n",
                     f"#if DEBUG\n#if FOO\nlet a = 1\n#else\n{line}#endif\n#endif\n",
                     f"#if FOO\n#if DEBUG\n#if os(iOS)\nlet a = 1\n#endif\n{line}#endif\n#endif\n",
                     f"#if STAGING\n#if DEBUG\nlet a = 1\n#endif\nlet b = 2\n#else\n#if DEBUG\n{line}#endif\n#endif\n"):
            with self.subTest(code=code):
                self.assertEqual(self.ios_guard(code), "pass")
        self.assertEqual(self.ios_guard(f"#if DEBUG\n#if FOO\n#endif\n#endif\n{line}"), "finding")

    def test_auth04_ios_not_shipped_conditions_are_a_declarative_tuple(self):
        self.assertEqual(audit.NOT_SHIPPED_CONDITIONS, ("DEBUG", "targetEnvironment(simulator)"))
        source = pathlib.Path(audit.__file__).read_text()
        block = source.split("NOT_SHIPPED_CONDITIONS = (\n", 1)[1].split("\n)\n", 1)[0].splitlines()
        self.assertEqual(len(block), len(audit.NOT_SHIPPED_CONDITIONS))
        for entry in block:
            with self.subTest(entry=entry):
                self.assertRegex(entry, r'^\s+"[^"]+",\s+#\s+\S')

    # MSK-557: custom conditions absent from the shipped configuration of the app's Xcode project.
    COND = "SWIFT_ACTIVE_COMPILATION_CONDITIONS"
    PROJECT = "App.xcodeproj/project.pbxproj"
    SCHEMES = "App.xcodeproj/xcshareddata/xcschemes/"

    @classmethod
    def pbx(cls, v):
        if isinstance(v, dict):
            return "{" + "".join(f"{cls.pbx(k)} = {cls.pbx(x)}; " for k, x in v.items()) + "}"
        if isinstance(v, (list, tuple)):
            return "(" + "".join(f"{cls.pbx(x)}, " for x in v) + ")"
        return '"' + v + '"'

    def xcode(self, targets, project=None, swift="Env.swift", synced=None, twice=False):
        """A project.pbxproj whose targets each compile App/<swift> and carry build configurations.

        targets: (name, product type, {configuration: build settings}); project: {configuration: build settings},
        default Debug and Release without settings. A (settings, xcconfig path) tuple adds a SOURCE_ROOT-relative
        baseConfigurationReference. synced: targets compile the App folder as an Xcode 16 synchronized group, with
        membership exceptions when synced == "exceptions". twice: a second, identical PBXProject object."""
        objs, ids = {}, iter(range(100, 1000))

        def new(o):
            objs[k := f"X{next(ids)}"] = o
            return k

        def config_list(configs):
            refs = []
            for name, settings in configs.items():
                settings, base = settings if isinstance(settings, tuple) else (settings, None)
                o = {"isa": "XCBuildConfiguration", "buildSettings": settings, "name": name}
                if base:
                    o["baseConfigurationReference"] = new({"isa": "PBXFileReference", "path": base,
                                                           "sourceTree": "SOURCE_ROOT"})
                refs.append(new(o))
            return new({"isa": "XCConfigurationList", "buildConfigurations": refs})

        ref = new({"isa": "PBXFileReference", "path": swift, "sourceTree": "<group>"})
        if synced:
            folder = new({"isa": "PBXFileSystemSynchronizedRootGroup", "path": "App", "sourceTree": "<group>",
                          **({"exceptions": ["E1"]} if synced == "exceptions" else {})})
        else:
            folder = new({"isa": "PBXGroup", "children": [ref], "path": "App", "sourceTree": "<group>"})
        main = new({"isa": "PBXGroup", "sourceTree": "<group>", "children": [folder]})
        tids = []
        for name, product_type, configs in targets:
            phase = new({"isa": "PBXSourcesBuildPhase", "files": [new({"isa": "PBXBuildFile", "fileRef": ref})]})
            tids.append(new({"isa": "PBXNativeTarget", "buildPhases": [] if synced else [phase], "name": name,
                             "productType": product_type, "buildConfigurationList": config_list(configs),
                             **({"fileSystemSynchronizedGroups": [folder]} if synced else {})}))
        objs["J1"] = {"isa": "PBXProject", "mainGroup": main, "targets": tids,
                      "buildConfigurationList": config_list({"Debug": {}, "Release": {}} if project is None else project)}
        if twice:
            objs["J2"] = objs["J1"]
        return "// !$*UTF8*$!\n" + self.pbx({"archiveVersion": "1", "objects": objs, "rootObject": "J1"}) + "\n"

    @staticmethod
    def scheme(configuration):
        attribute = "" if configuration is None else f' buildConfiguration = "{configuration}"'
        return ('<?xml version="1.0" encoding="UTF-8"?>\n<Scheme LastUpgradeVersion = "1600" version = "1.7">\n'
                f'   <BuildAction parallelizeBuildables = "YES"/>\n   <ArchiveAction{attribute}\n'
                '      revealArchiveInOrganizer = "YES">\n   </ArchiveAction>\n</Scheme>\n')

    def app(self, release, debug="DEBUG STAGING", name="App"):
        """One app target: Debug and Release settings for SWIFT_ACTIVE_COMPILATION_CONDITIONS (None leaves it unset)."""
        def settings(v):
            return {} if v is None else {self.COND: v}
        return (name, self.APP, {"Debug": settings(debug), "Release": settings(release)})

    def shipped(self, code=None, targets=None, project=None, files=None, swift="Env.swift"):
        """AUTH-04 outcome for App/<swift> (default: the reference under #if STAGING) in an Xcode project."""
        rel = f"App/{swift}"
        code = f"#if STAGING\n{self.STAGING_LINE}#endif\n" if code is None else code
        got = self.scan({"Package.resolved": self.IOS_PIN, "App/App.swift": "import AxeptioSDK\n",
                         self.PROJECT: self.xcode(targets or [self.app(None)], project, swift),
                         rel: "import AxeptioSDK\n" + code, **(files or {})})["AUTH-04"]
        return "finding" if got == f"finding:{rel}" else got

    def test_auth04_ios_condition_only_in_debug_with_release_archive_exempts(self):
        for files in ({}, {self.SCHEMES + "App.xcscheme": self.scheme("Release")}):
            for release in (None, "", "FOO", "$(inherited)", ["$(inherited)", "FOO"]):
                with self.subTest(files=files, release=release):
                    self.assertEqual(self.shipped(targets=[self.app(release)], files=files), "pass")

    def test_auth04_ios_condition_set_in_archive_configuration_is_a_finding(self):
        for release in ("STAGING", "FOO STAGING", ["FOO", "STAGING"], "$(inherited) STAGING"):
            with self.subTest(release=release):
                self.assertEqual(self.shipped(targets=[self.app(release)]), "finding")
        for project in ({"Debug": {}, "Release": {self.COND: "STAGING"}},):
            with self.subTest(project=project):
                self.assertEqual(self.shipped(targets=[self.app(None)], project=project), "finding")
                self.assertEqual(self.shipped(targets=[self.app("$(inherited)")], project=project), "finding")
        project = {"Debug": {}, "Release": {self.COND: "STAGING"}}
        self.assertEqual(self.shipped(targets=[self.app("FOO")], project=project), "pass")  # target level overrides

    def test_auth04_ios_custom_archive_configuration_from_the_scheme_is_honoured(self):
        def target(release, store):
            return [("App", self.APP, {"Debug": {self.COND: "STAGING"}, "Release": {self.COND: release},
                                       "AppStore": {self.COND: store}})]
        project = {"Debug": {}, "Release": {}, "AppStore": {}}
        for scheme_dir in (self.SCHEMES, "App.xcworkspace/xcshareddata/xcschemes/"):
            files = {scheme_dir + "App.xcscheme": self.scheme("AppStore")}
            with self.subTest(scheme_dir=scheme_dir):
                self.assertEqual(self.shipped(targets=target("STAGING", "FOO"), project=project, files=files), "pass")
                self.assertEqual(self.shipped(targets=target("FOO", "STAGING"), project=project, files=files), "finding")

    def test_auth04_ios_without_shared_scheme_falls_back_to_release(self):
        project = {"Debug": {}, "Release": {}, "AppStore": {}}
        targets = [("App", self.APP, {"Debug": {}, "Release": {self.COND: "STAGING"}, "AppStore": {}})]
        self.assertEqual(self.shipped(targets=targets, project=project), "finding")
        no_release = [("App", self.APP, {"Debug": {self.COND: "STAGING"}, "AppStore": {}})]
        self.assertEqual(self.shipped(targets=no_release, project={"Debug": {}, "AppStore": {}}), "finding")

    def test_auth04_ios_archive_configuration_missing_from_a_level_is_a_finding(self):
        files = {self.SCHEMES + "App.xcscheme": self.scheme("AppStore")}
        self.assertEqual(self.shipped(targets=[self.app("FOO")], files=files), "finding")  # target lacks AppStore
        target = [("App", self.APP, {"Release": {}, "AppStore": {}})]
        self.assertEqual(self.shipped(targets=target, project={"Release": {}}, files=files), "finding")  # project lacks it

    USER_SCHEMES = "App.xcodeproj/xcuserdata/dev.xcuserdatad/xcschemes/"

    def test_auth04_ios_user_scheme_archive_configuration_counts(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": {}, "Staging": {self.COND: "STAGING"}})]
        project = {"Debug": {}, "Release": {}, "Staging": {}}
        for user_dir in (self.USER_SCHEMES, "App.xcworkspace/xcuserdata/dev.xcuserdatad/xcschemes/"):
            user = {user_dir + "App.xcscheme": self.scheme("Staging")}
            with self.subTest(user_dir=user_dir):
                self.assertEqual(self.shipped(targets=targets, project=project, files=user), "finding")
                shared = {self.SCHEMES + "App.xcscheme": self.scheme("Release")}
                self.assertEqual(self.shipped(targets=targets, project=project, files={**user, **shared}), "finding")

    def test_auth04_ios_xcscheme_outside_an_xcschemes_folder_is_not_a_scheme(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": {self.COND: "STAGING"}, "AppStore": {}})]
        project = {"Debug": {}, "Release": {}, "AppStore": {}}
        for text in (self.scheme("AppStore"), "not xml"):
            with self.subTest(text=text):
                files = {"Docs/notes.xcscheme": text}
                self.assertEqual(self.shipped(targets=targets, project=project, files=files), "finding")
        stray = {"Docs/notes.xcscheme": "not xml", self.SCHEMES + "App.xcscheme": self.scheme("AppStore")}
        self.assertEqual(self.shipped(targets=targets, project=project, files=stray), "pass")

    def test_auth04_ios_xcschemes_folder_outside_an_xcode_bundle_is_not_a_scheme(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": {self.COND: "STAGING"}, "AppStore": {}})]
        project = {"Debug": {}, "Release": {}, "AppStore": {}}
        for rel in ("Docs/xcschemes/notes.xcscheme", "Docs/xcshareddata/xcschemes/notes.xcscheme",
                    "Docs/xcuserdata/dev.xcuserdatad/xcschemes/notes.xcscheme",
                    "App.xcodeproj/xcschemes/notes.xcscheme", "App.xcodeproj/xcuserdata/xcschemes/notes.xcscheme",
                    "App.xcodeproj/other/xcschemes/notes.xcscheme"):
            with self.subTest(rel=rel):
                files = {rel: self.scheme("AppStore")}
                self.assertEqual(self.shipped(targets=targets, project=project, files=files), "finding")
        for rel in ("ios/App.xcodeproj/xcshareddata/xcschemes/App.xcscheme",
                    "ios/App.xcworkspace/xcuserdata/dev.xcuserdatad/xcschemes/App.xcscheme"):
            with self.subTest(rel=rel):
                files = {rel: self.scheme("AppStore")}
                self.assertEqual(self.shipped(targets=targets, project=project, files=files), "pass")

    def test_auth04_ios_user_scheme_archiving_release_changes_nothing(self):
        user = {self.USER_SCHEMES + "App.xcscheme": self.scheme("Release")}
        self.assertEqual(self.shipped(targets=[self.app("FOO")], files=user), "pass")
        self.assertEqual(self.shipped(targets=[self.app("STAGING")], files=user), "finding")

    def test_auth04_ios_unreadable_user_scheme_is_a_finding(self):
        for text in ("not xml", self.scheme(None)):
            with self.subTest(text=text):
                self.assertEqual(self.shipped(targets=[self.app("FOO")], files={self.USER_SCHEMES + "App.xcscheme": text}),
                                 "finding")
        big = "<!-- " + "x" * audit.MAX_BYTES + " -->\n"
        self.assertEqual(self.shipped(targets=[self.app("FOO")], files={self.USER_SCHEMES + "Big.xcscheme": big}),
                         "finding")

    def test_auth04_ios_every_shared_scheme_archive_configuration_counts(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": {}, "Beta": {self.COND: "STAGING"}})]
        project = {"Debug": {}, "Release": {}, "Beta": {}}
        files = {self.SCHEMES + "App.xcscheme": self.scheme("Release"), self.SCHEMES + "Beta.xcscheme": self.scheme("Beta")}
        self.assertEqual(self.shipped(targets=targets, project=project, files=files), "finding")
        files[self.SCHEMES + "Beta.xcscheme"] = self.scheme("Release")
        self.assertEqual(self.shipped(targets=targets, project=project, files=files), "pass")

    def test_auth04_ios_unreadable_scheme_is_a_finding(self):
        for text in ("<Scheme><ArchiveAction buildConfiguration='Release'>", "not xml",
                     self.scheme(None), self.scheme(""), "<Other><ArchiveAction buildConfiguration='Release'/></Other>",
                     "<Scheme><BuildAction/></Scheme>",
                     '<!DOCTYPE s [<!ENTITY r "Release">]><Scheme><ArchiveAction buildConfiguration="&r;"/></Scheme>'):
            with self.subTest(text=text):
                files = {self.SCHEMES + "App.xcscheme": text}
                self.assertEqual(self.shipped(targets=[self.app("FOO")], files=files), "finding")

    def test_auth04_ios_reads_the_base_configuration_xcconfig(self):
        def target(xcconfig_path):
            return [("App", self.APP, {"Debug": {}, "Release": ({}, xcconfig_path)})]
        for text, expected in ((f"{self.COND} = STAGING\n", "finding"),
                               (f"{self.COND} = FOO STAGING;\n", "finding"),
                               (f"// note\n{self.COND} = FOO // STAGING\n", "pass"),
                               (f"{self.COND} = FOO\n", "pass"),
                               (f"{self.COND} = FOO;\n", "pass"),
                               (f"  {self.COND}=FOO  \n", "pass"),
                               ("OTHER_LDFLAGS = -ObjC\nOTHER_LDFLAGS = -lz\n", "pass"),
                               ("", "pass")):
            with self.subTest(text=text):
                files = {"Config/Release.xcconfig": text}
                self.assertEqual(self.shipped(targets=target("Config/Release.xcconfig"), files=files), expected)

    def test_auth04_ios_target_settings_override_the_xcconfig(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": ({self.COND: "FOO"}, "Config/Release.xcconfig")})]
        files = {"Config/Release.xcconfig": f"{self.COND} = STAGING\n"}
        self.assertEqual(self.shipped(targets=targets, files=files), "pass")
        targets = [("App", self.APP, {"Debug": {}, "Release": ({self.COND: "$(inherited)"}, "Config/Release.xcconfig")})]
        self.assertEqual(self.shipped(targets=targets, files=files), "finding")

    def test_auth04_ios_inherited_is_followed_one_level(self):
        for target, project, expected in (("$(inherited)", "STAGING", "finding"),
                                          ("${inherited}", "STAGING", "finding"),
                                          ("$(inherited) FOO", "BAR", "pass"),
                                          ("$(inherited)", None, "pass"),
                                          ("$(inherited)", "$(inherited)", "finding"),
                                          ("$(inherited)", "$(inherited) FOO", "finding")):
            with self.subTest(target=target, project=project):
                p = {"Debug": {}, "Release": {} if project is None else {self.COND: project}}
                self.assertEqual(self.shipped(targets=[self.app(target)], project=p), expected)

    def test_auth04_ios_inherited_from_the_project_xcconfig_is_deeper(self):
        project = {"Debug": {}, "Release": ({self.COND: "$(inherited)"}, "Config/Project.xcconfig")}
        files = {"Config/Project.xcconfig": f"{self.COND} = FOO\n"}
        self.assertEqual(self.shipped(targets=[self.app("$(inherited)")], project=project, files=files), "finding")
        self.assertEqual(self.shipped(targets=[self.app(None)], project=project, files=files), "pass")

    def test_auth04_ios_unresolved_xcconfig_is_a_finding(self):
        def target(path):
            return [("App", self.APP, {"Debug": {}, "Release": ({}, path)})]
        for text in ('#include "Shared.xcconfig"\n', '#include? "Shared.xcconfig"\n',
                     f"{self.COND}[config=Release] = FOO\n", f"{self.COND}[sdk=iphoneos*] = FOO\n",
                     f"{self.COND} = FOO\n{self.COND} = $(inherited) BAR\n", "not an assignment\n",
                     f"{self.COND} = $(EXTRA_CONDITIONS)\n", "OTHER_SWIFT_FLAGS = -DSTAGING\n",
                     'OTHER_SWIFT_FLAGS = "-DSTAGING"\n',
                     "OTHER_SWIFT_FLAGS = -DSTAGING\nOTHER_SWIFT_FLAGS = $(inherited) -Onone\n"):
            with self.subTest(text=text):
                files = {"Config/Release.xcconfig": text, "Config/Shared.xcconfig": ""}
                self.assertEqual(self.shipped(targets=target("Config/Release.xcconfig"), files=files), "finding")
        self.assertEqual(self.shipped(targets=target("Config/Missing.xcconfig")), "finding")
        self.assertEqual(self.shipped(targets=target("../Outside.xcconfig")), "finding")

    def test_auth04_ios_unresolved_build_settings_are_findings(self):
        for settings in ({self.COND: "$(EXTRA_CONDITIONS)"}, {self.COND: "FOO $(EXTRA)"}, {self.COND: "FOO=1"},
                         {self.COND: '\\"FOO\\"'}, {self.COND + "[sdk=iphoneos*]": "FOO"},
                         {self.COND: {"a": "b"}}, {self.COND: [["FOO"]]},
                         {"OTHER_SWIFT_FLAGS": "-DSTAGING"}, {"OTHER_SWIFT_FLAGS": "$(inherited) -D STAGING"},
                         {"OTHER_SWIFT_FLAGS": ["-D", "STAGING"]}, {"OTHER_SWIFT_FLAGS": "$(EXTRA_FLAGS)"},
                         {"OTHER_SWIFT_FLAGS": '$(inherited) \\"-DSTAGING\\"'},
                         {"OTHER_SWIFT_FLAGS[arch=arm64]": "-Onone"}):
            with self.subTest(settings=settings):
                targets = [("App", self.APP, {"Debug": {}, "Release": settings})]
                self.assertEqual(self.shipped(targets=targets), "finding")
        targets = [("App", self.APP, {"Debug": {}, "Release": {"OTHER_SWIFT_FLAGS": "$(inherited) -Xfrontend -warn-long-function-bodies=200"}})]
        self.assertEqual(self.shipped(targets=targets), "pass")

    def test_auth04_ios_other_swift_flags_at_any_level_count(self):
        project = {"Debug": {}, "Release": {"OTHER_SWIFT_FLAGS": "-D STAGING"}}
        self.assertEqual(self.shipped(targets=[self.app("FOO")], project=project), "finding")

    def test_auth04_ios_two_app_targets_with_different_values_is_a_finding(self):
        both = [self.app("FOO"), self.app("STAGING", name="AppPro")]
        self.assertEqual(self.shipped(targets=both), "finding")
        self.assertEqual(self.shipped(targets=list(reversed(both))), "finding")
        self.assertEqual(self.shipped(targets=[self.app("FOO"), self.app("BAR", name="AppPro")]), "pass")
        extension = ("Widget", "com.apple.product-type.app-extension", {"Debug": {}, "Release": {self.COND: "STAGING"}})
        self.assertEqual(self.shipped(targets=[self.app("FOO"), extension]), "finding")
        test = ("AppTests", self.UNIT, {"Debug": {}, "Release": {self.COND: "STAGING"}})
        self.assertEqual(self.shipped(targets=[self.app("FOO"), test]), "pass")

    def test_auth04_ios_declarative_list_keeps_applying(self):
        line = self.STAGING_LINE
        for targets in ([self.app("DEBUG")], [self.app("$(EXTRA)")]):
            with self.subTest(targets=targets):
                self.assertEqual(self.shipped(f"#if DEBUG\n{line}#endif\n", targets=targets), "pass")
        self.assertEqual(self.shipped(targets=[self.app("$(EXTRA)")]), "finding")

    def test_auth04_ios_shipped_configuration_follows_the_guard_stack(self):
        line = self.STAGING_LINE
        for code, expected in ((f"#if STAGING && os(iOS)\n{line}#endif\n", "pass"),
                               (f"#if STAGING || os(iOS)\n{line}#endif\n", "finding"),
                               (f"#if STAGING || QA\n{line}#endif\n", "pass"),
                               (f"#if STAGING || FOO\n{line}#endif\n", "finding"),
                               (f"#if os(iOS)\nlet a = 1\n#elseif STAGING\n{line}#endif\n", "pass"),
                               (f"#if !STAGING\n{line}#endif\n", "finding"),
                               (f"#if STAGING\nlet a = 1\n#else\n{line}#endif\n", "finding"),
                               (f"#if FOO\n{line}#endif\n", "finding"),
                               (f"#if true\n{line}#endif\n", "finding"),
                               (f"#if false\n{line}#endif\n", "finding"),
                               (f"#if canImport(UIKit)\n{line}#endif\n", "finding"),
                               (f"#if STAGING\n#endif\n{line}", "finding")):
            with self.subTest(code=code):
                self.assertEqual(self.shipped(code, targets=[self.app("FOO")]), expected)

    def test_auth04_ios_unreadable_project_is_a_finding(self):
        files = {self.PROJECT: "{ objects = { broken"}
        self.assertEqual(self.shipped(files=files), "finding")
        deep = "{ objects = " + "(" * 5000 + ")" * 5000 + "; }"
        self.assertEqual(self.shipped(files={self.PROJECT: deep}), "finding")
        self.assertEqual(self.shipped(files={"Other.xcodeproj/project.pbxproj": "{ broken"}), "finding")

    def test_auth04_ios_malformed_configuration_objects_are_findings(self):
        good = self.xcode([("App", self.APP, {"Debug": {}, "Release": ({}, "Config/Release.xcconfig")})])
        files = {"Config/Release.xcconfig": f"{self.COND} = FOO\n"}
        self.assertEqual(self.shipped(files={self.PROJECT: good, **files}), "pass")
        for old, new in (('"buildConfigurationList" = "X1', '"buildConfigurationList" = "Z1'),
                         ('"isa" = "XCConfigurationList"', '"isa" = "Other"'),
                         ('"buildSettings" = {}; "name" = "Release"', '"buildSettings" = "x"; "name" = "Release"'),
                         ('"baseConfigurationReference" = "X1', '"baseConfigurationReference" = "Z1'),
                         ('"sourceTree" = "SOURCE_ROOT"', '"sourceTree" = "SDKROOT"'),
                         ('"isa" = "XCBuildConfiguration"; "buildSettings" = {}; "name" = "Release"',
                          '"isa" = "PBXFileReference"; "buildSettings" = {}; "name" = "Release"'),
                         ('"buildConfigurationList" = "X1', '"buildConfigurationList" = ("X1", ); "x" = "X1'),
                         ('"objects" = {', '"objects" = "x"; "unused" = {'),
                         ('"objects" = {', '"other" = {')):
            text = good.replace(old, new, 1)
            with self.subTest(old=old, new=new):
                self.assertNotEqual(text, good)
                self.assertEqual(self.shipped(files={self.PROJECT: text, **files}), "finding")

    def test_auth04_ios_duplicate_project_object_is_a_finding(self):
        self.assertEqual(self.shipped(files={self.PROJECT: self.xcode([self.app("FOO")], twice=True)}), "finding")

    def test_auth04_ios_synchronized_folders_follow_their_membership(self):
        self.assertEqual(self.shipped(files={self.PROJECT: self.xcode([self.app("FOO")], synced=True)}), "pass")
        self.assertEqual(self.shipped(files={self.PROJECT: self.xcode([self.app("FOO")], synced="exceptions")}),
                         "finding")

    def test_auth04_ios_scheme_without_archive_configuration_is_a_finding_even_for_nameless_configurations(self):
        text = self.xcode([self.app("FOO")]).replace('; "name" = "Release"', "")
        files = {self.PROJECT: text, self.SCHEMES + "App.xcscheme": self.scheme(None)}
        self.assertEqual(self.shipped(files=files), "finding")

    def test_auth04_ios_unreadable_project_file_is_a_finding(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"Package.resolved": self.IOS_PIN, self.PROJECT: self.xcode([self.app("FOO")]),
                      "Other.xcodeproj/project.pbxproj": self.xcode([self.app("FOO")]),
                      "App/Env.swift": f"import AxeptioSDK\n#if STAGING\n{self.STAGING_LINE}#endif\n"})
            other = pathlib.Path(d, "Other.xcodeproj/project.pbxproj")
            other.chmod(0)
            try:
                if os.access(other, os.R_OK):
                    self.skipTest("running with read access to mode 000 files")
                got = outcomes(audit.scan(d, LATEST))["AUTH-04"]
            finally:
                other.chmod(0o644)
        self.assertEqual(got, "finding:App/Env.swift")

    def test_auth04_ios_duplicate_configuration_name_is_a_finding(self):
        good = self.xcode([self.app("STAGING", debug="FOO")])
        text = good.replace('"name" = "Debug"', '"name" = "Release"', 1)  # the first Release sets FOO only
        self.assertNotEqual(text, good)
        self.assertEqual(self.shipped(files={self.PROJECT: text}), "finding")

    def test_auth04_ios_synchronized_base_configuration_is_a_finding(self):
        targets = [("App", self.APP, {"Debug": {}, "Release": {}})]
        good = self.xcode(targets)
        text = good.replace('"name" = "Release"', '"name" = "Release"; "baseConfigurationReferenceAnchor" = "X999"; '
                            '"baseConfigurationReferenceRelativePath" = "Release.xcconfig"', 1)
        self.assertEqual(self.shipped(files={self.PROJECT: text}), "finding")

    def test_auth04_ios_without_shipping_target_is_a_finding(self):
        text = self.xcode([self.app("FOO")]).replace(self.APP, self.UNIT)
        self.assertEqual(self.shipped(files={self.PROJECT: text}), "pass")  # test-only membership, MSK-535 path
        # A second project with no shipping target adds nothing; a repo whose only project has none exempts nothing.
        lone = self.xcode([("AppTests", self.UNIT, {"Debug": {}, "Release": {}})])
        self.assertIsNone(audit._shipped_conditions(self.repo_of({self.PROJECT: lone})))

    def test_auth04_ios_file_outside_the_xcode_project_gets_no_extra_exemption(self):
        code = "import AxeptioSDK\n#if STAGING\n" + self.STAGING_LINE + "#endif\n"
        project = self.xcode([self.app("FOO")])
        for rel in ("Other/Env.swift", "Sources/Kit/Env.swift"):
            with self.subTest(rel=rel):
                got = self.scan({"Package.resolved": self.IOS_PIN, self.PROJECT: project, rel: code,
                                 "Package.swift": 'let p = Package(name: "Kit", targets: [.target(name: "Kit")])\n'})
                self.assertEqual(got["AUTH-04"], f"finding:{rel}")

    def test_auth04_ios_file_also_in_a_spm_target_gets_no_extra_exemption(self):
        files = {"Package.swift": 'let p = Package(name: "Kit", targets: [.target(name: "Kit", path: "App")])\n'}
        self.assertEqual(self.shipped(targets=[self.app("FOO")], files=files), "finding")

    def test_auth04_ios_unread_package_swift_gets_no_extra_exemption(self):
        big = 'let p = Package(name: "Kit", targets: [.target(name: "Kit", path: "App")])\n' + "// " + "x" * audit.MAX_BYTES
        self.assertEqual(self.shipped(targets=[self.app("FOO")], files={"Package.swift": big}), "finding")

    def test_auth04_ios_without_xcode_project_conditions_are_unresolved(self):
        self.assertIsNone(audit._shipped_conditions(self.repo_of({"App/Env.swift": "let a = 1\n"})))

    def test_auth04_ios_oversized_project_files_are_findings(self):
        big = "// " + "x" * audit.MAX_BYTES + "\n"
        for path in ("Other.xcodeproj/project.pbxproj", self.SCHEMES + "Big.xcscheme"):
            with self.subTest(path=path):
                self.assertEqual(self.shipped(targets=[self.app("FOO")], files={path: big}), "finding")

    def test_auth04_ios_xcconfig_outside_the_main_group_is_a_finding(self):
        good = self.xcode([("App", self.APP, {"Debug": {}, "Release": ({}, "Release.xcconfig")})])
        text = good.replace('"path" = "Release.xcconfig"; "sourceTree" = "SOURCE_ROOT"',
                            '"path" = "Release.xcconfig"; "sourceTree" = "<group>"', 1)
        self.assertNotEqual(text, good)
        # Not reachable from the main group: no repo path, so unresolved.
        self.assertEqual(self.shipped(files={self.PROJECT: text, "Release.xcconfig": f"{self.COND} = FOO\n"}), "finding")

    def repo_of(self, files):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d)
        write(d, files)
        return audit.Repo(pathlib.Path(d))

    IOS_PIN = '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.5.0"}}]}'

    def test_ios_toolchain_without_xcode_version_stays_manual(self):
        got = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App.xcodeproj/project.pbxproj": "IPHONEOS_DEPLOYMENT_TARGET = 17.0;\n",
            "App/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["VER-03"], "manual")

    def test_ios_toolchain_reads_xcode_version(self):
        ok = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App.xcodeproj/project.pbxproj": "IPHONEOS_DEPLOYMENT_TARGET = 17.0;\nLastUpgradeCheck = 1600;\n",
            "App/A.swift": "import AxeptioSDK\n",
        })
        old = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App.xcodeproj/project.pbxproj": "IPHONEOS_DEPLOYMENT_TARGET = 17.0;\nLastUpgradeCheck = 1520;\n",
            "App/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(ok["VER-03"], "pass")
        self.assertEqual(old["VER-03"], "finding:App.xcodeproj/project.pbxproj")

    def test_show_not_on_the_gated_path_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/Main.kt": ("import io.axeptio.sdk.AxeptioSDK\nfun start(a: Activity) {\n    AxeptioSDK.showConsentFlow(a)\n}\n"
                                + "\n" * 12 +
                                "fun watch() = repeatOnLifecycle(STARTED) {\n    AxeptioSDK.consentStatusFlow.collect { s ->\n"
                                "        log(s is ConsentStatus.Ready && s.shouldDisplayConsents)\n    }\n}\n"),
        })
        self.assertEqual(got["AND-03"], "finding:app/src/Main.kt")

    def test_ios_presentation_not_near_the_gate_is_a_finding(self):
        got = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App/V.swift": ("import AxeptioSDK\nfunc start(vc: UIViewController) {\n    Axeptio.shared.presentConsentFlow(from: vc, for: .all)\n}\n"
                            + "\n" * 20 + "var status = Axeptio.shared.consentStatus\n"),
        })
        self.assertEqual(got["IOS-03"], "finding:App/V.swift")

    def test_config_fetch_failed_shutdown_without_reinit_is_a_finding(self):
        got = self.scan({
            "app/build.gradle.kts": self.GRADLE,
            "app/src/Main.kt": ("import io.axeptio.sdk.AxeptioSDK\nwhen (s) {\n    is ConsentStatus.ConfigFetchFailed -> {\n"
                                "        AxeptioSDK.shutdown()\n    }\n}\n"),
        })
        self.assertEqual(got["AND-05"], "finding:app/src/Main.kt")

    def test_ios_config_fetch_failed_without_retry_is_a_finding(self):
        got = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App/V.swift": "import AxeptioSDK\nswitch status {\ncase .configFetchFailed:\n    break\ndefault: break\n}\n",
        })
        self.assertEqual(got["IOS-06"], "finding:App/V.swift")

    def test_ios_config_fetch_failed_retry_through_helper_passes(self):
        got = self.scan({
            "Package.resolved": self.IOS_PIN,
            "App/Start.swift": "import AxeptioSDK\nfunc startAxeptio() async {\n    await Axeptio.shared.initialize(with: c)\n}\n",
            "App/V.swift": "import AxeptioSDK\nswitch status {\ncase .configFetchFailed:\n    await startAxeptio()\ndefault: break\n}\n",
        })
        self.assertEqual(got["IOS-06"], "pass")

    def test_version_compare(self):
        self.assertEqual(audit.parse_version("v1.4.1"), (1, 4, 1))
        self.assertEqual(audit.parse_version("1.4"), (1, 4, 0))
        self.assertIsNone(audit.parse_version("1.+"))
        self.assertIsNone(audit.parse_version(None))

    def test_mask(self):
        self.assertEqual(audit.mask("abcdefgh"), "abcd…")
        self.assertEqual(audit.mask("ab"), "…")


class CliTest(unittest.TestCase):
    def test_cli_prints_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main([str(FIXTURES / "ios-compliant"), "--latest-ios", "1.5.0", "--latest-android", "1.5.0"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buf.getvalue())["meta"]["platforms"], ["ios"])

    def test_cli_no_sdk_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(err):
                code = audit.main([d])
        self.assertEqual(code, 2)
        self.assertEqual(buf.getvalue(), "")
        self.assertIn("no Axeptio native SDK", err.getvalue())


if __name__ == "__main__":
    unittest.main()
