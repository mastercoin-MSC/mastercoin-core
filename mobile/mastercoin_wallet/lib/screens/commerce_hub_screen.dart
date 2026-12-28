import 'package:flutter/material.dart';

import '../models/commerce_models.dart';
import 'checkout_screen.dart';
import 'merchant_pos_screen.dart';
import 'order_hub_screen.dart';

/// Commerce Hub tab shell: Checkout, Order Hub, and Instant Merchant POS
/// behind one bottom-navigation destination (Refs #806, #70).
class CommerceHubScreen extends StatelessWidget {
  const CommerceHubScreen({
    super.key,
    required this.link,
    required this.trustInput,
    required this.orders,
    required this.reviews,
    required this.merchantAddress,
    this.posSplits = const [],
    this.onConfirm,
  });

  final CommerceLink link;
  final MerchantTrustInput trustInput;
  final List<CommerceOrder> orders;
  final List<StorefrontReview> reviews;
  final String merchantAddress;
  final List<SplitLeg> posSplits;
  final ValueChanged<CheckoutDraft>? onConfirm;

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 3,
      child: Column(
        key: const Key('commerce-hub-screen'),
        children: [
          const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.shopping_cart_checkout), text: 'Checkout'),
              Tab(icon: Icon(Icons.receipt_long), text: 'Orders'),
              Tab(icon: Icon(Icons.point_of_sale), text: 'POS'),
            ],
          ),
          Expanded(
            child: TabBarView(
              children: [
                CheckoutScreen(
                  link: link,
                  trustInput: trustInput,
                  onConfirm: onConfirm,
                ),
                OrderHubScreen(orders: orders, reviews: reviews),
                MerchantPosScreen(
                  merchantAddress: merchantAddress,
                  asset: link.asset,
                  splits: posSplits,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
