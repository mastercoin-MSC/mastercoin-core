import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  override func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    super.scene(scene, willConnectTo: session, options: connectionOptions)
    if let appDelegate = UIApplication.shared.delegate as? AppDelegate {
      if let controller = window?.rootViewController as? FlutterViewController {
        appDelegate.attachChannels(to: controller)
      }
      for ctx in connectionOptions.urlContexts {
        appDelegate.deliverIncomingUri(ctx.url.absoluteString)
      }
    }
  }

  override func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
    if let appDelegate = UIApplication.shared.delegate as? AppDelegate {
      for ctx in URLContexts {
        appDelegate.deliverIncomingUri(ctx.url.absoluteString)
      }
    }
  }

  override func sceneWillResignActive(_ scene: UIScene) {
    if let appDelegate = UIApplication.shared.delegate as? AppDelegate {
      appDelegate.showPrivacyCurtain(in: window)
    }
    super.sceneWillResignActive(scene)
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    if let appDelegate = UIApplication.shared.delegate as? AppDelegate {
      appDelegate.hidePrivacyCurtain()
    }
    super.sceneDidBecomeActive(scene)
  }
}
