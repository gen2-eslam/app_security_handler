// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "app_security_handler",
    platforms: [
        .iOS("18.0")
    ],
    products: [
        .library(name: "app-security-handler", targets: ["app_security_handler"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(name: "app_security_handler_native"),
        .target(
            name: "app_security_handler",
            dependencies: [
                "app_security_handler_native",
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ],
            resources: [
                // Says that the plugin collects nothing.
                .process("PrivacyInfo.xcprivacy")
            ]
        )
    ]
)
