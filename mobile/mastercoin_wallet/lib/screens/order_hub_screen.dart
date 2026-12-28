import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../utils/commerce_checkout.dart';

/// Order Hub: timeline cards (`Paid -> Shipped -> Protected -> Delivered`),
/// the blind Storefront Passport review filter, and 1-tap
/// selective-disclosure receipt export.
class OrderHubScreen extends StatefulWidget {
  const OrderHubScreen({
    super.key,
    required this.orders,
    required this.reviews,
    this.disclosureFields = const {
      ReceiptField.orderId,
      ReceiptField.merchant,
      ReceiptField.amount,
      ReceiptField.asset,
      ReceiptField.status,
      ReceiptField.timestamp,
    },
  });

  final List<CommerceOrder> orders;
  final List<StorefrontReview> reviews;
  final Set<ReceiptField> disclosureFields;

  @override
  State<OrderHubScreen> createState() => _OrderHubScreenState();
}

class _OrderHubScreenState extends State<OrderHubScreen> {
  ReviewFilter _filter = ReviewFilter.myNetwork;
  String? _exportedJson;

  @override
  Widget build(BuildContext context) {
    final validReviews = widget.reviews
        .where((r) => r.rating >= 1 && r.rating <= 5)
        .toList(growable: false);
    final skippedInvalidCount = widget.reviews.length - validReviews.length;
    final visibleReviews = filterReviews(validReviews, _filter);

    return ListView(
      key: const Key('order-hub-screen'),
      padding: const EdgeInsets.all(16),
      children: [
        const Text('Order Hub',
            style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
        const SizedBox(height: 8),
        if (widget.orders.isEmpty)
          const Text('No commerce orders yet.')
        else
          for (final order in widget.orders)
            _OrderCard(
              order: order,
              disclosureFields: widget.disclosureFields,
              onExported: (json) => setState(() => _exportedJson = json),
            ),
        const SizedBox(height: 16),
        const Text('Storefront Reviews',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
        const SizedBox(height: 6),
        const Text(
            'Reviews are blinded — authors show as pseudonymous buyer tags.'),
        if (skippedInvalidCount > 0)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              'Skipped $skippedInvalidCount review(s) with out-of-range rating.',
              key: const Key('reviews-invalid-rating-notice'),
              style: TextStyle(
                fontSize: 12,
                color: Theme.of(context).colorScheme.error,
              ),
            ),
          ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          children: [
            for (final filter in ReviewFilter.values)
              ChoiceChip(
                key: Key('review-filter-${filter.name}'),
                label: Text(filter.label),
                selected: _filter == filter,
                onSelected: (_) => setState(() => _filter = filter),
              ),
          ],
        ),
        const SizedBox(height: 8),
        if (visibleReviews.isEmpty)
          const Text('No reviews under this filter yet.')
        else
          for (var i = 0; i < visibleReviews.length; i++)
            Card(
              key: Key('review-${blindedReviewKeyTag(visibleReviews[i], i)}'),
              child: ListTile(
                leading: const Icon(Icons.rate_review_outlined),
                title: Text(blindedAuthorLabel(visibleReviews[i])),
                subtitle: Text(visibleReviews[i].text),
                trailing: Text('${visibleReviews[i].rating}/5'),
              ),
            ),
        if (_exportedJson != null) ...[
          const SizedBox(height: 12),
          const Text('Receipt export (selective disclosure)'),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: Colors.black26,
              borderRadius: BorderRadius.circular(10),
            ),
            child: SelectableText(_exportedJson!,
                style:
                    const TextStyle(fontFamily: 'monospace', fontSize: 12)),
          ),
        ],
      ],
    );
  }
}

class _OrderCard extends StatelessWidget {
  const _OrderCard({
    required this.order,
    required this.disclosureFields,
    required this.onExported,
  });

  final CommerceOrder order;
  final Set<ReceiptField> disclosureFields;
  final ValueChanged<String> onExported;

  void _export(BuildContext context) {
    final json = exportReceiptJson(
      CommerceReceipt.fromOrder(order),
      fields: disclosureFields,
    );
    Clipboard.setData(ClipboardData(text: json));
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
          content: Text('Receipt JSON copied (selected fields only).')),
    );
    onExported(json);
  }

  @override
  Widget build(BuildContext context) {
    return Card(
      key: Key('order-${order.id}'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Expanded(
                  child: Text(order.title,
                      style: const TextStyle(
                          fontSize: 16, fontWeight: FontWeight.bold)),
                ),
                Text(formatAtomicAmount(order.amountAtomic, order.asset),
                    style: const TextStyle(fontFamily: 'monospace')),
              ],
            ),
            Text('Merchant: ${order.merchant} · Order ${order.id}'),
            const SizedBox(height: 12),
            _Timeline(status: order.status),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              children: [
                OutlinedButton.icon(
                  key: Key('export-receipt-${order.id}'),
                  onPressed: () => _export(context),
                  icon: const Icon(Icons.receipt_long),
                  label: const Text('Export receipt'),
                ),
                OutlinedButton.icon(
                  onPressed: () {
                    final csv = ordersToCsv([order]);
                    Clipboard.setData(ClipboardData(text: csv));
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Order CSV copied.')),
                    );
                  },
                  icon: const Icon(Icons.table_view),
                  label: const Text('Export CSV'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _Timeline extends StatelessWidget {
  const _Timeline({required this.status});

  final OrderStatus status;

  @override
  Widget build(BuildContext context) {
    return Row(
      key: Key('timeline-${status.name}'),
      children: [
        for (var i = 0; i < OrderStatus.values.length; i++) ...[
          if (i > 0)
            Expanded(
              child: Divider(
                thickness: 2,
                color: i <= status.index
                    ? Theme.of(context).colorScheme.primary
                    : null,
              ),
            ),
          Column(
            children: [
              Icon(
                i <= status.index
                    ? Icons.check_circle
                    : Icons.radio_button_unchecked,
                size: 20,
                color: i <= status.index
                    ? Theme.of(context).colorScheme.primary
                    : null,
              ),
              Text(OrderStatus.values[i].label,
                  style: const TextStyle(fontSize: 11)),
            ],
          ),
        ],
      ],
    );
  }
}
